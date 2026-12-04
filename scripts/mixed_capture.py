"""Installed root-only capture supervisor. Standard library only; no checkout imports."""

import argparse
import ipaddress
import json
import os
import re
import select
import signal
import subprocess
import sys
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--campaign", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or not re.fullmatch(r"[a-f0-9]{32}", args.campaign):
        raise ValueError("Invalid capture invocation")
    peer = ipaddress.ip_address(args.peer)
    if peer.version != 4 or not peer.is_private or peer.is_loopback:
        raise ValueError("Peer must be a private lab IPv4 address")
    routes = json.loads(subprocess.check_output(["ip", "-j", "route", "get", str(peer)]))
    if len(routes) != 1 or routes[0].get("dev") != args.interface or "gateway" in routes[0]:
        raise ValueError("Peer must be directly connected")
    own = routes[0].get("prefsrc") or routes[0].get("src")
    if not own:
        raise ValueError("Cannot determine lab source address")
    ipaddress.IPv4Address(own)
    for family in ("-4", "-6"):
        routes = json.loads(
            subprocess.check_output(["ip", "-j", family, "route", "show", "table", "all"])
        )
        if any(r.get("dst") == "default" or r.get("gateway") for r in routes):
            raise ValueError("Routed connectivity is forbidden during capture")
    gid = int(os.environ["SUDO_GID"])
    base = Path("/var/lib/kappanet/mixed")
    for folder in (base.parent, base, base / args.campaign):
        if folder.is_symlink():
            raise ValueError("Capture directory cannot be a symlink")
        folder.mkdir(exist_ok=True, parents=True)
        if folder.stat().st_uid != 0:
            raise ValueError("Capture directory must be root-owned")
    folder = base / args.campaign
    os.chown(folder, 0, gid)
    folder.chmod(0o2750)
    os.umask(0o027)
    process = log = None
    path = logpath = None
    started = 0
    lifetime = time.monotonic() + 1800
    index = 0

    def stop():
        nonlocal process, log
        if process is None:
            raise ValueError("No capture active")
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        log.close()
        result = {"pcap": str(path), "log": str(logpath), "returncode": process.returncode}
        process = log = None
        return result

    try:
        while time.monotonic() < lifetime:
            if process is not None and (
                process.poll() is not None
                or time.monotonic() - started > 70
                or path.stat().st_size > 32_000_000
            ):
                stop()
                raise ValueError("Capture died or reached a hard limit")
            if not select.select([sys.stdin], [], [], 0.1)[0]:
                continue
            line = sys.stdin.readline(1024)
            if not line:
                break
            action = json.loads(line)["action"]
            if action == "start":
                if process is not None or index >= 24:
                    raise ValueError("Capture already active or segment limit reached")
                path = folder / f"{index:03}.pcap"
                logpath = folder / f"{index:03}.tcpdump.log"
                if path.exists() or logpath.exists():
                    raise ValueError("Refusing overwrite")
                log = logpath.open("x")
                process = subprocess.Popen(
                    [
                        "/usr/bin/tcpdump",
                        "-i",
                        args.interface,
                        "-nn",
                        "-s",
                        "0",
                        "-U",
                        "-Z",
                        "root",
                        "-w",
                        str(path),
                        f"host {peer} and host {own} and tcp and (port 8000 or port 2222 or port 2121 or portrange 8001-8005)",
                    ],
                    stderr=log,
                    stdout=subprocess.DEVNULL,
                    env={**os.environ, "LC_ALL": "C"},
                )
                started = time.monotonic()
                while time.monotonic() - started < 5:
                    if process.poll() is not None:
                        raise ValueError("tcpdump failed")
                    if path.exists() and "listening on" in logpath.read_text():
                        break
                    time.sleep(0.05)
                else:
                    raise ValueError("Capture readiness timeout")
                index += 1
                result = {"ready": True}
            elif action == "stop":
                result = stop()
            elif action == "exit":
                break
            else:
                raise ValueError("Unknown capture action")
            print(json.dumps(result), flush=True)
    finally:
        if process is not None:
            stop()


if __name__ == "__main__":
    main()
