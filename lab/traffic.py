"""Bounded, journaled traffic. No redirects, proxy use, or arbitrary destinations."""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import logging
import os
import random
import socket
import time
from collections import Counter
from pathlib import Path
from typing import Any

from lab.common import (
    LABELS,
    ROOT,
    bounded,
    cli_entry,
    identifier,
    load_config,
    network_check,
    save_json,
    utc_now,
    validate_target,
    versions,
)


def http_operation(target: str, port: int, source: str, path: str, timeout: float) -> dict:
    record: dict[str, Any] = {
        "start": utc_now(),
        "dst_ip": target,
        "dst_port": port,
        "src_ip": source,
        "protocol": 6,
        "path": path,
    }
    connection = http.client.HTTPConnection(
        target, port, timeout=timeout, source_address=(source, 0)
    )
    try:
        connection.connect()
        record["src_port"] = connection.sock.getsockname()[1]
        connection.request(
            "GET", path, headers={"Connection": "close", "User-Agent": "KappaNetLab/0.2"}
        )
        response = connection.getresponse()
        record["status"] = response.status
        record["bytes"] = len(response.read(131073))
        record["success"] = response.status == 200 and record["bytes"] <= 131072
    except (OSError, http.client.HTTPException) as error:
        record.update(success=False, error=str(error))
    finally:
        connection.close()
    record["end"] = utc_now()
    return record


def scan_operation(target: str, port: int, source: str, timeout: float) -> dict:
    record = {
        "start": utc_now(),
        "dst_ip": target,
        "dst_port": port,
        "src_ip": source,
        "protocol": 6,
    }
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.bind((source, 0))
        record["src_port"] = connection.getsockname()[1]
        try:
            connection.connect((target, port))
            record.update(outcome="open", success=True)
        except ConnectionRefusedError:
            record.update(outcome="closed", success=True)
        except OSError as error:
            record.update(outcome="unreachable", success=False, error=str(error))
    record["end"] = utc_now()
    return record


def syn_operation(target: str, port: int, source: str, sport: int, sequence: int) -> dict:
    from scapy.all import IP, TCP, sr1

    record = {
        "src_ip": source,
        "dst_ip": target,
        "src_port": sport,
        "dst_port": port,
        "protocol": 6,
        "sequence": sequence,
        "start": utc_now(),
    }
    reply = sr1(
        IP(src=source, dst=target) / TCP(sport=sport, dport=port, seq=sequence, flags="S"),
        timeout=0.5,
        retry=0,
        verbose=False,
    )
    record.update(
        end=utc_now(),
        success=True,
        outcome="response" if reply is not None else "timeout; SYN emitted",
    )
    return record


def clock_probe(cfg: dict) -> dict:
    observations = []
    for _ in range(3):
        connection = http.client.HTTPConnection(
            cfg["lab"]["victim_ip"], cfg["http"]["port"], timeout=2
        )
        before = time.time()
        try:
            connection.request("GET", "/time", headers={"Connection": "close"})
            response = connection.getresponse()
            remote = json.loads(response.read(1024))["epoch"]
            after = time.time()
            observations.append(
                {
                    "offset": remote - (before + after) / 2,
                    "uncertainty": (after - before) / 2,
                    "verified": True,
                }
            )
        finally:
            connection.close()
    best = min(observations, key=lambda item: item["uncertainty"])
    if best["uncertainty"] > cfg["experiment"]["clock_tolerance_seconds"]:
        raise ValueError("Clock probe uncertainty too high")
    return best


def run_scenario(
    cfg: dict, scenario: str, experiment_id: str, output: Path, overrides: dict | None = None
) -> dict:
    identifier(experiment_id)
    if scenario not in LABELS:
        raise ValueError("Scenario is not implemented in Phase 1")
    if output.exists():
        raise ValueError(f"Refusing to overwrite {output}")
    target = validate_target((overrides or {}).get("target") or cfg["lab"]["victim_ip"], cfg)
    parameters = dict(cfg["traffic"])
    parameters.update(
        {k: v for k, v in (overrides or {}).items() if v is not None and k in parameters}
    )
    for name, lo, hi in [
        ("duration", 4, 120),
        ("max_requests", 1, 500),
        ("max_connections", 1, 4),
        ("rate", 0.1, 20),
    ]:
        bounded(parameters[name], lo, hi, name)
    for name in ("max_requests", "max_connections", "seed"):
        if type(parameters[name]) is not int:
            raise ValueError(f"{name} must be an integer")
    parameters["rate"] *= random.Random(parameters["seed"]).uniform(0.6, 1.0)
    port = (overrides or {}).get("port") or cfg["http"]["port"]
    bounded(port, 1024, 65535, "port")
    # Overrides cannot silently escape the configured service/capture scope.
    if port != cfg["http"]["port"]:
        raise ValueError("Change the HTTP port in config.yaml on both VMs")
    if scenario == "syn_burst":
        bounded(parameters["duration"], 4, 30, "SYN duration")
        bounded(parameters["max_requests"], 1, 200, "SYN budget")
        if os.geteuid() != 0:
            raise ValueError("SYN-only sending requires explicit sudo; use the documented command")
    interface = network_check(cfg, "generator")
    rng = random.Random(parameters["seed"])
    result = {
        "experiment_id": experiment_id,
        "scenario": scenario,
        "label": LABELS[scenario],
        "generator_ip": cfg["lab"]["generator_ip"],
        "victim_ip": target,
        "target_ports": sorted(set(parameters["scan_ports"]))
        if scenario == "port_scan"
        else [port],
        "configuration": parameters,
        "random_seed": parameters["seed"],
        "interface": interface,
        "software_versions": versions(),
        "start": utc_now(),
        "status": "running",
        "operations": [],
    }
    if (overrides or {}).get("clock_probe", False):
        result["clock"] = clock_probe(cfg)
    else:
        result["clock"] = {"offset": 0.0, "uncertainty": 0.25, "verified": False}
    result["start"] = utc_now()  # Exclude clock-probe requests from scenario ground truth.
    result["profile"] = (overrides or {}).get("profile", "mixed")
    save_json(output, result)
    deadline = time.monotonic() + parameters["duration"]
    operations = result["operations"]
    error: BaseException | None = None
    try:
        # Keep second-resolution extractor timestamps away from the scenario boundaries.
        time.sleep(1.25)
        traffic_deadline = deadline - 1.25
        ports = sorted(set(parameters["scan_ports"]))
        count = parameters["max_requests"]
        futures = []
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=parameters["max_connections"]
        ) as pool:
            for index in range(count):
                remaining = traffic_deadline - time.monotonic()
                if remaining <= 0:
                    break
                # Never enqueue an unbounded backlog behind slow connections.
                active = [f for f in futures if not f.done()]
                if len(active) >= parameters["max_connections"]:
                    concurrent.futures.wait(
                        active, timeout=remaining, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    remaining = traffic_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                timeout = max(0.01, min(1.0, remaining / 4))
                if scenario == "port_scan":
                    future = pool.submit(
                        scan_operation,
                        target,
                        ports[index % len(ports)],
                        result["generator_ip"],
                        timeout,
                    )
                elif scenario == "syn_burst":
                    future = pool.submit(
                        syn_operation,
                        target,
                        port,
                        result["generator_ip"],
                        20000 + index,
                        rng.getrandbits(32),
                    )
                else:
                    path = rng.choice([*cfg["http"]["paths"], "/file"])
                    if path not in ("/", "/small", "/medium", "/health", "/file"):
                        raise ValueError("Only built-in harmless HTTP paths are allowed")
                    future = pool.submit(
                        http_operation, target, port, result["generator_ip"], path, timeout
                    )
                futures.append(future)
                delay = 1 / parameters["rate"]
                if scenario == "benign":
                    # Periodic keeps the base interval. Bursty groups four requests
                    # without exceeding the same effective start-rate ceiling.
                    mode = result["profile"]
                    if mode == "bursty" and index % 4 == 3:
                        delay *= 4
                    if mode == "paced" or (mode == "mixed" and index % 12 >= 6):
                        delay *= rng.uniform(1, 3)
                    if mode == "mixed" and rng.random() < 0.08:
                        delay += rng.uniform(0.5, 1.5)
                time.sleep(min(delay, max(0, traffic_deadline - time.monotonic())))
            operations.extend(f.result() for f in futures)
        time.sleep(min(1.25, max(0, deadline - time.monotonic())))
        result["status"] = (
            "completed" if operations and all(o["success"] for o in operations) else "failed"
        )
    except BaseException as caught:
        error = caught
        result.update(status="failed", error=str(caught))
    finally:
        result.update(
            end=utc_now(),
            operation_count=len(operations),
            successful_operations=sum(bool(o["success"]) for o in operations),
            response_statuses=dict(Counter(str(o["status"]) for o in operations if "status" in o)),
        )
        save_json(output, result)
    if error:
        raise error
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=LABELS)
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    parser.add_argument("--target")
    parser.add_argument(
        "--profile", choices=["mixed", "paced", "periodic", "bursty"], default="mixed"
    )
    parser.add_argument("--port", type=int)
    parser.add_argument("--max-requests", type=int)
    parser.add_argument("--max-connections", type=int)
    parser.add_argument("--rate", type=float)
    parser.add_argument("--duration", type=float)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--experiment-id", required=True)
    args = parser.parse_args()
    args.clock_probe = True
    result = run_scenario(
        load_config(args.config),
        args.scenario,
        args.experiment_id,
        ROOT / "data/manifests" / f"{identifier(args.experiment_id)}.traffic.json",
        vars(args),
    )
    logging.info(
        "%s: %s (%s operations)", args.experiment_id, result["status"], result["operation_count"]
    )
    if result["status"] != "completed":
        raise ValueError("Scenario failed; inspect traffic journal")


if __name__ == "__main__":
    cli_entry(main)
