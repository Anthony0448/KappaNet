"""VM1 controller: local generator, key-only SSH victim capture, verified artifacts."""

from __future__ import annotations

import argparse
import json
import logging
import shlex
import time
from pathlib import Path

from lab.common import (
    LABELS,
    ROOT,
    cli_entry,
    command,
    digest,
    identifier,
    load_config,
    network_check,
    save_json,
    utc_now,
    versions,
)
from lab.pcap import validate_pcap
from lab.traffic import http_operation, run_scenario


class Victim:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        ssh = cfg["ssh"]
        self.options = [
            "-i",
            str(Path(ssh["key"]).expanduser()),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            f"UserKnownHostsFile={Path(ssh['known_hosts']).expanduser()}",
        ]
        self.destination = f"{ssh['user']}@{cfg['lab']['victim_ip']}"

    def run(self, arguments: list[str], timeout: float = 30) -> str:
        return command(
            ["ssh", *self.options, self.destination, shlex.join(arguments)], timeout=timeout
        ).stdout

    def capture(self, action: str, *args: str) -> dict:
        return json.loads(
            self.run(["sudo", "-n", "/usr/local/sbin/kappanet-capture", action, *args])
        )

    def fetch(self, source: str, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            raise ValueError(f"Artifact already exists: {destination}")
        temporary = destination.with_suffix(destination.suffix + ".partial")
        command(["scp", *self.options, f"{self.destination}:{source}", str(temporary)], timeout=60)
        temporary.replace(destination)

    def preflight(self) -> dict:
        local_config_hash = digest(ROOT / "config.yaml")
        root = self.cfg["ssh"]["remote_root"]
        before = time.time()
        remote = json.loads(
            self.run(
                [root + "/.venv/bin/python", root + "/scripts/preflight.py", "--role", "victim"]
            )
        )
        after = time.time()
        tolerance = self.cfg["experiment"]["clock_tolerance_seconds"]
        uncertainty = (after - before) / 2
        offset = remote["epoch"] - (before + after) / 2
        if abs(offset) + uncertainty > tolerance:
            raise ValueError(
                "VM clocks differ or SSH timing is uncertain; synchronize clocks before isolation"
            )
        if (
            remote["config_sha256"] != local_config_hash
            or remote["installed_config_sha256"] != local_config_hash
        ):
            raise ValueError(
                "VM configs or installed capture config differ; copy config and rerun victim setup"
            )
        return {
            "remote": remote,
            "clock_offset_seconds": offset,
            "clock_uncertainty_seconds": uncertainty,
        }


def run_experiment(cfg: dict, scenario: str, experiment_id: str) -> dict:
    identifier(experiment_id)
    manifest = ROOT / "data/manifests" / f"{experiment_id}.json"
    traffic = manifest.with_name(f"{experiment_id}.traffic.json")
    if manifest.exists() or traffic.exists():
        raise ValueError("Experiment ID already exists")
    network_check(cfg, "generator")
    victim = Victim(cfg)
    state = {
        "experiment_id": experiment_id,
        "scenario": scenario,
        "label": LABELS[scenario],
        "generator_ip": cfg["lab"]["generator_ip"],
        "victim_ip": cfg["lab"]["victim_ip"],
        "configuration": cfg,
        "software_versions": versions(),
        "created": utc_now(),
        "status": "failed",
    }
    capture_started = False
    failure = None
    try:
        state["preflight"] = victim.preflight()
        service = http_operation(
            cfg["lab"]["victim_ip"], cfg["http"]["port"], cfg["lab"]["generator_ip"], "/health", 1
        )
        if not service["success"]:
            raise ValueError("Victim HTTP service unavailable")
        time.sleep(cfg["experiment"]["cooldown"])
        started = victim.capture("start", scenario, experiment_id)
        capture_started = True
        if started["experiment_id"] != experiment_id or started["status"] != "capturing":
            raise ValueError("Capture failed readiness check")
        state["capture_start"] = started
        result = run_scenario(cfg, scenario, experiment_id, traffic)
        state["traffic"] = result
        if result["status"] != "completed":
            raise ValueError("Traffic execution failed")
    except BaseException as error:
        failure = error
        state["error"] = str(error)
    finally:
        if capture_started:
            try:
                capture = victim.capture("stop")
                if capture["experiment_id"] != experiment_id:
                    raise ValueError("Capture identity mismatch")
                state["capture"] = capture
                filename = capture["capture_file"]
                local = ROOT / "data/pcaps" / filename
                victim.fetch("/var/lib/kappanet/captures/" + filename, local)
                state["pcap_validation"] = validate_pcap(local)
                for suffix, folder in [
                    ("capture.json", "data/manifests"),
                    ("tcpdump.log", "data/manifests"),
                ]:
                    artifact = f"{scenario}_{experiment_id}.{suffix}"
                    victim.fetch("/var/lib/kappanet/captures/" + artifact, ROOT / folder / artifact)
                if capture["status"] != "completed":
                    raise ValueError("Capture failed validation or reached a limit")
                if state["pcap_validation"]["sha256"] != capture["validation"]["sha256"]:
                    raise ValueError("Capture changed in transfer")
                state["capture_file"] = filename
            except BaseException as error:
                failure = failure or error
                state["capture_error"] = str(error)
        state["status"] = "completed" if failure is None else "failed"
        state["finished"] = utc_now()
        save_json(manifest, state)
    if failure:
        raise failure
    logging.info("Completed %s: %s", scenario, experiment_id)
    return state


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["run", "run-all"])
    parser.add_argument("scenario", choices=LABELS, nargs="?")
    parser.add_argument("--experiment-id", type=identifier)
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.runs <= 20:
        parser.error("--runs must be 1-20")
    if args.action == "run" and not args.scenario:
        parser.error("run requires a scenario")
    if args.experiment_id and (args.runs != 1 or args.action != "run"):
        parser.error("Explicit ID requires a single run")
    cfg = load_config()
    scenarios = [args.scenario] if args.action == "run" else list(LABELS)
    for _ in range(args.runs):
        for scenario in scenarios:
            experiment_id = args.experiment_id or f"{scenario}_{time.time_ns()}"
            run_experiment(cfg, scenario, experiment_id)
            time.sleep(cfg["experiment"]["cooldown"])


if __name__ == "__main__":
    cli_entry(main)
