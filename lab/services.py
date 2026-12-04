"""Start and stop only this checkout's HTTP service with process identity checks."""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from lab.common import ROOT, cli_entry, load_config, save_json


def identity(pid: int) -> str:
    return Path(f"/proc/{pid}/stat").read_text().split()[21]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["start", "stop"])
    args = parser.parse_args()
    runtime = ROOT / "runtime"
    runtime.mkdir(exist_ok=True)
    state_path = runtime / "service.json"
    if state_path.exists():
        state = json.loads(state_path.read_text())
        try:
            alive = identity(state["pid"]) == state["ticks"]
        except FileNotFoundError:
            alive = False
        if alive:
            if args.action == "start":
                return
            os.kill(state["pid"], signal.SIGTERM)
            for _ in range(50):
                try:
                    if identity(state["pid"]) != state["ticks"]:
                        break
                except FileNotFoundError:
                    break
                time.sleep(0.1)
            state_path.unlink(missing_ok=True)
            return
    if args.action == "stop":
        return
    cfg = load_config()
    from lab.traffic import http_operation

    with (runtime / "server.log").open("a") as log:
        process = subprocess.Popen(
            [sys.executable, str(ROOT / "vm2-victim/server.py")],
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
    save_json(state_path, {"pid": process.pid, "ticks": identity(process.pid)})
    for _ in range(40):
        if process.poll() is not None:
            raise ValueError("HTTP service failed; inspect runtime/server.log")
        if http_operation(
            cfg["lab"]["victim_ip"], cfg["http"]["port"], cfg["lab"]["victim_ip"], "/health", 0.2
        )["success"]:
            return
        time.sleep(0.1)
    process.terminate()
    raise ValueError("HTTP startup timed out")


if __name__ == "__main__":
    cli_entry(main)
