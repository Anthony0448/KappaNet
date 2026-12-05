"""Finite two-VM mixed lab campaigns. Control traffic never supplies model features."""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import ftplib
import ipaddress
import json
import logging
import os
import platform
import random
import re
import secrets
import socket
import subprocess
import time
import uuid
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import asyncssh

from lab.adaptation_plan import context
from lab.common import ROOT, cli_entry, digest, save_json, utc_now
from lab.lab_network import inspect_network
from lab.mixed_http_client import RequestBudget, http_workload
from lab.mixed_scenarios import ATTACKS, HTTP_ATTACKS, LABELS, PORTS
from lab.mixed_services import Services
from lab.pcap import validate_pcap
from lab.traffic import http_operation, scan_operation

DISCOVERY, CONTROL = 18002, 18003


def verify_receiver_collection(hello):
    expected = context()
    remote = hello.get("collection")
    if hello.get("workload_version") != "kappanet-bounded-v3":
        raise ValueError("Update both VMs: receiver workload version differs")
    if expected is None:
        if remote is not None:
            raise ValueError("Start the same collection mode on both VMs")
    elif not isinstance(remote, dict) or any(remote.get(k) != v for k, v in expected.items()):
        raise ValueError("Generator/receiver collection phases differ")


def interface_info(selected=None):
    return inspect_network(selected)


def discover(role, own, network, instance, timeout=300):
    candidates = {}
    first = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", DISCOVERY))
        sock.settimeout(0.25)
        deadline = time.monotonic() + timeout
        next_send = 0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if now >= next_send:
                sock.sendto(
                    json.dumps({"v": 1, "role": role, "instance": instance}).encode(),
                    (str(network.broadcast_address), DISCOVERY),
                )
                next_send = now + 0.5
            try:
                payload, (ip, _) = sock.recvfrom(1024)
                data = json.loads(payload)
                if (
                    ip == own
                    or ipaddress.ip_address(ip) not in network
                    or ip in (str(network.network_address), str(network.broadcast_address))
                ):
                    continue
                if data.get("v") != 1 or data.get("role") != (
                    "generator" if role == "receiver" else "receiver"
                ):
                    continue
                uuid.UUID(data["instance"])
                candidates[(ip, data["instance"])] = now
                first = first or now
            except (socket.timeout, ValueError, KeyError, TypeError):
                pass
            if len(candidates) > 1:
                raise ValueError("Multiple opposite-role peers discovered; isolate exactly two VMs")
            if first and now - first >= 3:
                # Keep advertising briefly so both sides finish their observation window.
                for _ in range(4):
                    sock.sendto(
                        json.dumps({"v": 1, "role": role, "instance": instance}).encode(),
                        (str(network.broadcast_address), DISCOVERY),
                    )
                    time.sleep(0.25)
                return next(iter(candidates))
    raise ValueError("Peer discovery timed out")


async def receive(reader, timeout=80):
    line = await asyncio.wait_for(reader.readline(), timeout)
    if not line:
        raise ValueError("Peer disconnected")
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("Expected control object")
    return data


async def send(writer, data):
    writer.write(json.dumps(data, allow_nan=False).encode() + b"\n")
    await writer.drain()


def schedule(seed, segments):
    rng = random.Random(seed)
    attacks = []
    while len(attacks) < segments:
        block = [*ATTACKS, *ATTACKS, None, None, None, None]
        rng.shuffle(block)
        attacks.extend(block)
    attacks = attacks[:segments]
    return [
        {
            "index": i,
            "attack": attack,
            "attack_start": rng.uniform(15, 40),
            "attack_seconds": rng.uniform(10, 14),
            "benign_interval": rng.uniform(0.5, 1.4),
            "attack_interval": rng.uniform(0.5, 1),
            "flood_interval": rng.uniform(0.25, 0.5),
            "slow_seconds": rng.uniform(2, 4),
            "benign_weights": [
                rng.randint(3, 8),
                rng.randint(1, 3),
                rng.randint(1, 3),
                rng.randint(1, 3),
                rng.randint(1, 3),
            ],
        }
        for i, attack in enumerate(attacks)
    ]


async def authentication(target, source, protocol, user, password, attack, port=None):
    port = port or (2222 if protocol == "ssh" else 2121)
    record = {
        "start": utc_now(),
        "src_ip": source,
        "dst_ip": target,
        "dst_port": port,
        "protocol": 6,
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    sock.bind((source, 0))
    record["src_port"] = sock.getsockname()[1]
    try:
        await asyncio.to_thread(sock.connect, (target, port))
        if protocol == "ssh":
            sock.setblocking(False)
            conn = await asyncssh.connect(
                target,
                port,
                sock=sock,
                username=user,
                password=password,
                known_hosts=None,
                client_keys=[],
                agent_path=None,
                preferred_auth="password",
                login_timeout=2,
            )
            conn.close()
            await conn.wait_closed()
        else:

            def ftp_login():
                ftp = ftplib.FTP(timeout=2)
                ftp.sock = sock
                ftp.af = socket.AF_INET
                ftp.file = sock.makefile("r", encoding=ftp.encoding)
                try:
                    ftp.welcome = ftp.getresp()
                    ftp.login(user, password)
                    ftp.pwd()
                    ftp.quit()
                finally:
                    ftp.close()

            await asyncio.to_thread(ftp_login)
        record.update(success=not attack, authenticated=True, outcome="authenticated")
    except (asyncssh.PermissionDenied, ftplib.error_perm):
        record.update(success=attack, authenticated=False, outcome="rejected")
    except (OSError, asyncssh.Error, EOFError) as exc:
        record.update(success=False, outcome=type(exc).__name__)
    finally:
        sock.close()
        record["end"] = utc_now()
    return record


async def generate_segment(target, own, user, password, plan, seed):
    rng = random.Random(seed)
    start = time.monotonic()
    records = []
    benign_slots, attack_slots = asyncio.Semaphore(4), asyncio.Semaphore(2)
    tasks = []
    attack_seconds = plan.get("attack_seconds", 10)
    attack_end = start + plan["attack_start"] + attack_seconds
    flood_budget = RequestBudget(attack_end)

    async def operation(scenario, deadline):
        async with benign_slots if scenario == "benign" else attack_slots:
            if time.monotonic() >= deadline:
                return
            if scenario == "port_scan":
                result = await asyncio.to_thread(scan_operation, target, rng.choice(PORTS), own, 1)
            elif scenario in HTTP_ATTACKS:
                result = await http_workload(
                    target,
                    own,
                    user,
                    password,
                    scenario,
                    rng,
                    deadline,
                    flood_budget if scenario in ("hulk", "goldeneye") else None,
                    varied=True,
                )
            else:
                protocol = (
                    scenario.split("_")[0]
                    if scenario != "benign"
                    else rng.choices(
                        ["http", "ssh", "ftp", "benign_login", "benign_keepalive"],
                        plan.get("benign_weights", [6, 1, 1, 1, 1]),
                    )[0]
                )
                if protocol == "http":
                    began = time.monotonic()
                    result = await asyncio.to_thread(
                        http_operation,
                        target,
                        8000,
                        own,
                        rng.choice(["/", "/small", "/medium", "/file", "/health"]),
                        2,
                    )
                    result["max_response_seconds"] = time.monotonic() - began
                    result["mean_response_seconds"] = result["max_response_seconds"]
                elif protocol in ("benign_login", "benign_keepalive"):
                    result = await http_workload(
                        target, own, user, password, protocol, rng, deadline, varied=True
                    )
                else:
                    result = await authentication(
                        target,
                        own,
                        protocol,
                        user,
                        "wrong-" + secrets.token_hex(8) if scenario != "benign" else password,
                        scenario != "benign",
                    )
            records.append(
                {
                    **result,
                    "operation_id": f"{plan['index']}:{len(records)}",
                    "scenario_id": scenario,
                    "reference_category": LABELS[scenario],
                    "label": LABELS[scenario],
                    "implementation": "kappanet-bounded-v3",
                }
            )

    async def stream(scenario, begin, end):
        await asyncio.sleep(max(0, start + begin - time.monotonic()))
        if scenario in ("slow_headers", "slow_body"):
            while time.monotonic() < start + end - 1:
                deadline = min(start + end, time.monotonic() + plan.get("slow_seconds", 3))
                tasks.extend(asyncio.create_task(operation(scenario, deadline)) for _ in range(2))
                await asyncio.sleep(
                    min(plan.get("slow_seconds", 3) + 0.5, max(0, start + end - time.monotonic()))
                )
            return
        interval = (
            plan.get("benign_interval", 0.5)
            if scenario == "benign"
            else plan.get("flood_interval", 0.25)
            if scenario == "hulk"
            else plan.get("attack_interval", 0.5)
        )
        while time.monotonic() < start + end:
            tasks.append(asyncio.create_task(operation(scenario, start + end)))
            await asyncio.sleep(min(interval, max(0, start + end - time.monotonic())))

    streams = [stream("benign", 1.25, 55)]
    if plan["attack"]:
        streams.append(
            stream(plan["attack"], plan["attack_start"], plan["attack_start"] + attack_seconds)
        )
    try:
        await asyncio.gather(*streams)
        await asyncio.gather(*tasks)
        await asyncio.sleep(max(0, start + 60 - time.monotonic()))
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return records


async def while_connected(work, reader):
    task = asyncio.create_task(work)
    disconnected = asyncio.create_task(reader.read(1))
    try:
        await asyncio.wait([task, disconnected], return_when=asyncio.FIRST_COMPLETED)
        if disconnected.done():
            raise ValueError("Receiver disconnected or sent unexpected data during generation")
        return await task
    finally:
        task.cancel()
        disconnected.cancel()
        await asyncio.gather(task, disconnected, return_exceptions=True)


async def capture_command(process, action):
    process.stdin.write(json.dumps({"action": action}).encode() + b"\n")
    await process.stdin.drain()
    return await receive(process.stdout, 10)


async def receiver(args, info, peer, own_id, peer_id):
    interface, own, _ = info
    campaign = uuid.uuid4().hex
    folder = ROOT / "data/mixed" / campaign
    folder.mkdir(parents=True, exist_ok=False)
    manifest = {
        "protocol": "automixed-v1",
        "campaign": campaign,
        "status": "incomplete",
        "segments": [],
        "receiver_ip": own,
        "generator_ip": peer,
        "created": utc_now(),
        "environment": platform.platform(),
        "settings": {
            "ports": PORTS,
            "segment_seconds": 60,
            "attack_seconds": 10,
            "background_rate": 2,
            "attack_rate": 2,
            "flood_rate": 4,
            "flood_request_budget": 40,
            "benign_concurrency": 4,
            "attack_concurrency": 2,
        },
        "source_sha256": {
            str(p.relative_to(ROOT)): digest(p)
            for root in (ROOT / "lab", ROOT / "scripts")
            for p in root.glob("*.py")
        },
        "requirements_sha256": digest(ROOT / "requirements.txt"),
        "scenario_mapping": LABELS,
        "workload_version": "kappanet-bounded-v3",
        "unsupported_categories": ["Bot", "DDoS"],
    }
    manifest["collection"] = (
        {**context(), "batch_id": os.environ["KAPPANET_BATCH_ID"]} if context() else None
    )
    manifest["settings"].update(
        attack_seconds=[10, 14],
        background_interval=[0.5, 1.4],
        slow_operation_seconds=[2, 4],
        note="Rates are ceilings; actual per-segment profiles are in journals",
    )
    save_json(folder / "manifest.json", manifest)
    user, password = "lab", secrets.token_urlsafe(24)
    token = secrets.token_hex(24)
    supervisor = None
    done = asyncio.get_running_loop().create_future()
    claimed = False

    async def handler(reader, writer):
        nonlocal claimed, supervisor
        if claimed or writer.get_extra_info("peername")[0] != peer:
            writer.close()
            return
        claimed = True
        try:
            hello = await receive(reader, 10)
            if (
                hello.get("collection") != context()
                or hello.get("workload_version") != "kappanet-bounded-v3"
            ):
                raise ValueError("Collection phase/version mismatch; update and restart both VMs")
            if (
                hello.get("v") != 1
                or hello.get("instance") != peer_id
                or hello.get("receiver") != own_id
            ):
                raise ValueError("Discovery/control identity mismatch")
            if hello.get("scenarios") != sorted(ATTACKS):
                raise ValueError("Generator/receiver scenario capabilities differ")
            await asyncio.to_thread(subprocess.run, ["sudo", "-v"], check=True)
            manifest["seed"] = hello["seed"]
            manifest["expected_segments"] = hello["segments"]
            if type(hello["segments"]) is not int or not 1 <= hello["segments"] <= 24:
                raise ValueError("Invalid campaign length")
            supervisor = await asyncio.create_subprocess_exec(
                "sudo",
                "-n",
                "/usr/bin/python3",
                "-I",
                "/usr/local/lib/kappanet/mixed_capture.py",
                "--interface",
                interface,
                "--peer",
                peer,
                "--campaign",
                campaign,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
            )
            await send(
                writer,
                {
                    "v": 1,
                    "token": token,
                    "user": user,
                    "password": password,
                    "campaign": campaign,
                    "scenarios": sorted(ATTACKS),
                    "collection": manifest["collection"],
                    "workload_version": "kappanet-bounded-v3",
                },
            )
            active = None
            while True:
                request = await receive(reader)
                if request.get("token") != token:
                    raise ValueError("Campaign token mismatch")
                action = request.get("action")
                if action == "time":
                    await send(writer, {"epoch": time.time()})
                elif action == "start" and active is None:
                    if len(manifest["segments"]) >= 24:
                        raise ValueError("Segment limit exceeded")
                    active = {"start": utc_now()}
                    await capture_command(supervisor, "start")
                    await send(writer, {"ready": True})
                elif action == "finish" and active is not None:
                    result = await capture_command(supervisor, "stop")
                    active["end"] = utc_now()
                    pcap = Path(result["pcap"])
                    log = Path(result["log"]).read_text()
                    drops = re.search(r"(\d+) packets? dropped by kernel", log)
                    if result["returncode"] != 0 or drops is None or int(drops[1]) != 0:
                        raise ValueError("Capture failed or reports missing/positive drops")
                    validation = validate_pcap(pcap)
                    index = len(manifest["segments"])
                    (folder / pcap.name).write_bytes(pcap.read_bytes())
                    (folder / f"{index:03}.tcpdump.log").write_text(log)
                    journal = request["journal"]
                    if not 0 <= journal["clock"]["uncertainty"] <= 0.25:
                        raise ValueError("Clock uncertainty exceeds .25 seconds")
                    for op in journal["operations"]:
                        if (
                            op.get("label") not in LABELS.values()
                            or (
                                "scenario_id" in op and LABELS.get(op["scenario_id"]) != op["label"]
                            )
                            or op.get("src_ip") != peer
                            or op.get("dst_ip") != own
                            or op.get("dst_port") not in PORTS
                        ):
                            raise ValueError("Operation journal outside paired scope")
                    save_json(folder / f"{index:03}.traffic.json", journal)
                    manifest["segments"].append(
                        {
                            **active,
                            "pcap": pcap.name,
                            "validation": validation,
                            "journal": f"{index:03}.traffic.json",
                            "dropped": 0,
                        }
                    )
                    save_json(folder / "manifest.json", manifest)
                    active = None
                    await send(writer, {"saved": True})
                elif action == "complete" and active is None:
                    if len(manifest["segments"]) != manifest["expected_segments"]:
                        raise ValueError("Incomplete segment count")
                    manifest["status"] = "complete"
                    manifest["source_revision"] = subprocess.check_output(
                        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
                    ).strip()
                    manifest["source_dirty"] = bool(
                        subprocess.check_output(
                            ["git", "status", "--porcelain"], cwd=ROOT, text=True
                        )
                    )
                    save_json(folder / "manifest.json", manifest)
                    await send(writer, {"complete": True})
                    break
                else:
                    raise ValueError("Invalid control state/action")
            if not done.done():
                done.set_result(None)
        except BaseException as exc:
            if not done.done():
                done.set_exception(exc)
        finally:
            writer.close()

    try:
        async with Services(own, folder, user, password):
            server = await asyncio.start_server(handler, own, CONTROL, limit=1_000_000)
            async with server:
                await asyncio.wait_for(done, 1750)
    finally:
        if supervisor:
            supervisor.stdin.close()
            try:
                await asyncio.wait_for(supervisor.wait(), 8)
            except asyncio.TimeoutError:
                supervisor.terminate()
        capture_folder = Path("/var/lib/kappanet/mixed") / campaign
        if capture_folder.exists():
            for artifact in capture_folder.iterdir():
                if artifact.suffix in {".pcap", ".log"} and not (folder / artifact.name).exists():
                    (folder / artifact.name).write_bytes(artifact.read_bytes())
        manifest["files_sha256"] = {
            p.name: digest(p) for p in folder.iterdir() if p.is_file() and p.name != "manifest.json"
        }
        save_json(folder / "manifest.json", manifest)
        with ZipFile(folder.with_suffix(".zip"), "x", ZIP_DEFLATED) as archive:
            for p in sorted(folder.iterdir()):
                archive.write(p, p.name)
        print(f"Capture bundle: {folder.with_suffix('.zip')} ({manifest['status']})", flush=True)


async def generator(args, own, peer, own_id, peer_id):
    for attempt in range(30):
        try:
            reader, writer = await asyncio.open_connection(peer, CONTROL, limit=1_000_000)
            break
        except OSError:
            await asyncio.sleep(1)
    else:
        raise ValueError("Receiver control service did not start")
    try:
        await send(
            writer,
            {
                "v": 1,
                "instance": own_id,
                "receiver": peer_id,
                "segments": args.segments,
                "scenarios": sorted(ATTACKS),
                "seed": args.seed,
                "collection": context(),
                "workload_version": "kappanet-bounded-v3",
            },
        )
        hello = await receive(reader, 120)
        verify_receiver_collection(hello)
        if hello.get("scenarios") != sorted(ATTACKS):
            raise ValueError("Generator/receiver scenario capabilities differ")
        token = hello["token"]
        folder = ROOT / "data/mixed" / hello["campaign"]
        folder.mkdir(parents=True, exist_ok=False)
        plan = schedule(args.seed, args.segments)
        save_json(folder / "schedule.json", plan)
        for segment in plan:
            clocks = []
            for _ in range(3):
                before = time.time()
                await send(writer, {"action": "time", "token": token})
                remote = (await receive(reader, 5))["epoch"]
                after = time.time()
                clocks.append(
                    {
                        "offset": remote - (before + after) / 2,
                        "uncertainty": (after - before) / 2,
                        "verified": True,
                    }
                )
            clock = min(clocks, key=lambda c: c["uncertainty"])
            if clock["uncertainty"] > 0.25:
                raise ValueError("Clock probe uncertainty exceeds .25 seconds")
            await send(writer, {"action": "start", "token": token})
            if not (await receive(reader, 10)).get("ready"):
                raise ValueError("Capture not ready")
            journal = {"clock": clock, "seed": args.seed, "plan": segment, "start": utc_now()}
            journal["operations"] = await while_connected(
                generate_segment(
                    peer,
                    own,
                    hello["user"],
                    hello["password"],
                    segment,
                    args.seed + segment["index"],
                ),
                reader,
            )
            journal["end"] = utc_now()
            save_json(folder / f"{segment['index']:03}.traffic.json", journal)
            await send(writer, {"action": "finish", "token": token, "journal": journal})
            if not (await receive(reader, 60)).get("saved"):
                raise ValueError("Receiver did not save segment")
            print(f"Saved segment {segment['index'] + 1}/{args.segments}", flush=True)
            await asyncio.sleep(5)
        await send(writer, {"action": "complete", "token": token})
        await receive(reader, 10)
    finally:
        writer.close()
        await writer.wait_closed()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["generator", "receiver"])
    parser.add_argument("--interface")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--segments", type=int, default=22, choices=range(1, 25))
    args = parser.parse_args()
    if args.seed is None:
        args.seed = secrets.randbits(32)
    lockpath = ROOT / "runtime/mixed.lock"
    lockpath.parent.mkdir(exist_ok=True)
    with lockpath.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            try:
                info = interface_info(args.interface)
                break
            except ValueError as exc:
                logging.warning("%s; waiting for isolated lab networking", exc)
                time.sleep(5)
        instance = str(uuid.uuid4())
        print("Waiting for opposite-role peer on isolated network...", flush=True)
        peer, peer_id = discover(args.role, info[1], info[2], instance)
        print(f"Paired with {peer}", flush=True)
        if args.role == "receiver":
            asyncio.run(receiver(args, info, peer, instance, peer_id))
        else:
            asyncio.run(generator(args, info[1], peer, instance, peer_id))


if __name__ == "__main__":
    cli_entry(main)
