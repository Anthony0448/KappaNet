"""Root-owned bounded capture helper installed by victim setup, not run from the checkout."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import signal
import subprocess
import time
from pathlib import Path

from lab.common import (
    LABELS,
    cli_entry,
    command,
    identifier,
    load_config,
    network_check,
    save_json,
    utc_now,
)
from lab.pcap import validate_pcap

BASE = Path("/var/lib/kappanet/captures")
STATE = BASE / "active.json"
CONFIG = Path("/etc/kappanet/config.yaml")
ADMIN = "/usr/local/lib/kappanet/capture_admin.py"


def capture_filter(cfg: dict, scenario: str) -> str:
    ports = cfg["traffic"]["scan_ports"] if scenario == "port_scan" else [cfg["http"]["port"]]
    return (
        f"host {cfg['lab']['generator_ip']} and host {cfg['lab']['victim_ip']} "
        "and tcp and (" + " or ".join(f"port {p}" for p in sorted(set(ports))) + ")"
    )


def process_ticks(pid: int) -> str:
    return Path(f"/proc/{pid}/stat").read_text().split()[21]


def process_matches(state: dict) -> bool:
    try:
        pid = state["worker_pid"]
        stat = Path(f"/proc/{pid}/stat").read_text().split()
        return (
            stat[21] == state["worker_start_ticks"]
            and "capture_admin.py" in Path(f"/proc/{pid}/cmdline").read_text()
        )
    except (FileNotFoundError, KeyError, ProcessLookupError):
        return False


def worker(scenario: str, experiment_id: str) -> None:
    cfg = load_config(CONFIG)
    interface = network_check(cfg, "victim")
    stem = f"{scenario}_{experiment_id}"
    path = BASE / f"{stem}.pcap"
    meta = BASE / f"{stem}.capture.json"
    lock = (BASE / "capture.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if path.exists() or meta.exists():
        raise ValueError("Capture ID already exists")
    stop = False

    def request_stop(*_) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGUSR1, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    args = [
        "/usr/bin/tcpdump",
        "-i",
        interface,
        "-nn",
        "-s",
        "0",
        "-U",
        "-Z",
        "root",
        "-c",
        "200000",
        "-w",
        str(path),
        capture_filter(cfg, scenario),
    ]
    state = {
        "experiment_id": experiment_id,
        "scenario": scenario,
        "status": "starting",
        "capture_file": path.name,
        "start": utc_now(),
        "interface": interface,
        "filter": args[-1],
        "command": args,
        "tcpdump_version": command(["/usr/bin/tcpdump", "--version"], timeout=5).stdout.strip(),
        "worker_pid": os.getpid(),
        "worker_start_ticks": process_ticks(os.getpid()),
    }
    save_json(STATE, state)
    log_path = BASE / f"{stem}.tcpdump.log"
    process = None
    try:
        with log_path.open("w") as log:
            process = subprocess.Popen(
                args, stdout=subprocess.DEVNULL, stderr=log, env={**os.environ, "LC_ALL": "C"}
            )
            state["tcpdump_pid"] = process.pid
            deadline = time.monotonic() + cfg["capture"]["max_seconds"]
            while process.poll() is None and not stop and time.monotonic() < deadline:
                if (
                    path.exists()
                    and "listening on " in log_path.read_text()
                    and state["status"] == "starting"
                ):
                    state["status"] = "capturing"
                    save_json(STATE, state)
                if path.exists() and path.stat().st_size >= cfg["capture"]["max_mb"] * 1_000_000:
                    state["limit_reached"] = "size"
                    break
                time.sleep(0.1)
            if not stop:
                state["limit_reached"] = state.get("limit_reached", "time_or_packet_limit")
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            process.wait(timeout=8)
        state.update(end=utc_now(), returncode=process.returncode, statistics=log_path.read_text())
        text = state["statistics"]
        state["packet_statistics"] = {}
        for key, pattern in {
            "captured": r"(\d+) packets? captured",
            "received": r"(\d+) packets? received by filter",
            "dropped": r"(\d+) packets? dropped by kernel",
        }.items():
            match = re.search(pattern, text)
            state["packet_statistics"][key] = int(match.group(1)) if match else None
        state["validation"] = validate_pcap(path)
        state["status"] = (
            "completed" if process.returncode == 0 and not state.get("limit_reached") else "failed"
        )
    except BaseException as error:
        state.update(status="failed", end=utc_now(), error=str(error))
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        save_json(meta, state)
        save_json(STATE, state)


def main() -> None:
    if os.geteuid() != 0:
        raise ValueError("Use the installed sudo capture helper")
    os.umask(0o027)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "stop", "status", "worker"])
    parser.add_argument("scenario", choices=LABELS, nargs="?")
    parser.add_argument("experiment_id", type=identifier, nargs="?")
    args = parser.parse_args()
    if args.action in ("start", "worker") and (not args.scenario or not args.experiment_id):
        parser.error("start requires scenario and experiment_id")
    if args.action == "worker":
        worker(args.scenario, args.experiment_id)
        return
    if args.action == "start":
        load_config(CONFIG)
        if STATE.exists():
            previous = json.loads(STATE.read_text())
            if process_matches(previous):
                raise ValueError("A capture is already active")
        path = BASE / f"{args.scenario}_{args.experiment_id}.pcap"
        if path.exists():
            raise ValueError("Refusing to overwrite capture")
        log = (BASE / "supervisor.log").open("a")
        process = subprocess.Popen(
            ["/usr/bin/python3", "-I", ADMIN, "worker", args.scenario, args.experiment_id],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
        log.close()
        for _ in range(100):
            if STATE.exists():
                state = json.loads(STATE.read_text())
                if state.get("worker_pid") == process.pid and state["status"] == "capturing":
                    print(json.dumps(state))
                    return
            if process.poll() is not None:
                raise ValueError("Capture worker failed; inspect supervisor.log")
            time.sleep(0.1)
        process.terminate()
        raise ValueError("Capture startup timed out")
    if not STATE.exists():
        raise ValueError("No capture state exists")
    state = json.loads(STATE.read_text())
    if args.action == "stop" and process_matches(state):
        os.kill(state["worker_pid"], signal.SIGUSR1)
        for _ in range(120):
            state = json.loads(STATE.read_text())
            if state["status"] in ("completed", "failed"):
                break
            time.sleep(0.1)
        else:
            raise ValueError("Timed out stopping capture")
    if state["status"] == "capturing" and not process_matches(state):
        raise ValueError("Capture worker disappeared")
    print(json.dumps(state))


if __name__ == "__main__":
    cli_entry(main)
