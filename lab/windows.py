"""Manual artifact assembly and aligned, offline 10-second observations."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
from scapy.all import IP, TCP, PcapReader, PcapWriter

from lab.common import LABELS, ROOT, cli_entry, digest, epoch, load_config, save_json
from lab.extraction import IDENTIFIERS, extract_one, read_features

TEMPORAL = {
    "syn_total",
    "syn_peak",
    "iat_mean",
    "iat_std",
    "completion_ratio",
    "syn_ack_ratio",
    "rst_frequency",
    "distinct_ports",
    "connections",
    "direction_ratio",
    "peak_average_ratio",
}
META = {"experiment_id", "scenario", "label", "observation_id", "seed", "profile"}


def packet_key(packet) -> tuple | None:
    if IP not in packet or TCP not in packet:
        return None
    return (packet[IP].src, int(packet[TCP].sport), packet[IP].dst, int(packet[TCP].dport), 6)


def temporal(packets: list, generator: str, start: float) -> dict:
    times = sorted(float(p.time) for p in packets)
    iat = np.diff(times)
    syns, replies, completed, ports, forward = set(), set(), set(), set(), 0
    syn_count = rst = 0
    bins = np.zeros(10)
    syn_bins = np.zeros(10)
    for p in packets:
        t, ip = p[TCP], p[IP]
        index = min(9, max(0, int(float(p.time) - start)))
        bins[index] += 1
        rst += bool(int(t.flags) & 4)
        if ip.src == generator:
            forward += 1
            key = (int(t.sport), int(t.dport))
            ports.add(int(t.dport))
            if int(t.flags) & 2 and not int(t.flags) & 16:
                syns.add(key)
                syn_count += 1
                syn_bins[index] += 1
            if int(t.flags) & 16 and not int(t.flags) & 6 and key in replies:
                completed.add(key)
        elif int(t.flags) & 18 == 18:
            replies.add((int(t.dport), int(t.sport)))

    def ratio(a: float, b: float) -> float:
        return float(a / b) if b else 0.0

    return dict(
        syn_total=syn_count,
        syn_peak=float(max(syn_bins)),
        iat_mean=float(np.mean(iat)) if len(iat) else 0.0,
        iat_std=float(np.std(iat)) if len(iat) else 0.0,
        completion_ratio=ratio(len(completed), len(syns)),
        syn_ack_ratio=ratio(syn_count, len(replies)),
        rst_frequency=ratio(rst, len(packets)),
        distinct_ports=len(ports),
        connections=len(syns),
        direction_ratio=ratio(forward, len(packets) - forward),
        peak_average_ratio=ratio(max(bins), len(packets) / 10),
    )


def assemble(manifests: Path, pcaps: Path, cfg: dict) -> list[dict]:
    result, hashes, ids = [], set(), set()
    for path in sorted(manifests.glob("*.traffic.json")):
        traffic = json.loads(path.read_text())
        eid, scenario = traffic["experiment_id"], traffic["scenario"]
        if scenario not in {"benign", "port_scan", "syn_burst"}:
            continue
        if eid in ids:
            raise ValueError("Duplicate experiment identity")
        ids.add(eid)
        cap_path = manifests / f"{scenario}_{eid}.capture.json"
        cap = json.loads(cap_path.read_text())
        if cap["experiment_id"] != eid or cap["scenario"] != scenario:
            raise ValueError("Capture identity mismatch")
        if cap["status"] != "completed" or traffic["status"] != "completed":
            raise ValueError(f"Incomplete experiment {eid}")
        if not traffic.get("clock", {}).get("verified"):
            raise ValueError(f"Missing verified clock mapping: {eid}")
        if traffic["clock"]["uncertainty"] > cfg["experiment"]["clock_tolerance_seconds"]:
            raise ValueError("Clock uncertainty exceeds policy")
        if (
            traffic["generator_ip"] != cfg["lab"]["generator_ip"]
            or traffic["victim_ip"] != cfg["lab"]["victim_ip"]
        ):
            raise ValueError("Endpoint configuration mismatch")
        filename = cap["capture_file"]
        if Path(filename).name != filename:
            raise ValueError("Invalid capture filename")
        pcap = pcaps / filename
        fingerprint = digest(pcap)
        if fingerprint != cap["validation"]["sha256"] or fingerprint in hashes:
            raise ValueError("Capture hash mismatch or reused capture")
        hashes.add(fingerprint)
        if cap.get("packet_statistics", {}).get("dropped") != 0:
            raise ValueError("Capture reports dropped packets")
        offset = traffic["clock"]["offset"]
        lo, hi = epoch(traffic["start"]) + offset, epoch(traffic["end"]) + offset
        if lo < epoch(cap["start"]) or hi > epoch(cap["end"]):
            raise ValueError("Capture does not enclose scenario")
        result.append(
            dict(
                experiment_id=eid,
                scenario=scenario,
                label=LABELS[scenario],
                configuration=cfg,
                traffic=traffic,
                capture=cap,
                capture_file=filename,
                start=lo,
                end=hi,
                pcap_sha256=fingerprint,
                journal_sha256=digest(path),
                capture_metadata_sha256=digest(cap_path),
            )
        )
    if not result:
        raise ValueError("No matching manual experiment artifacts")
    return result


def build(manifests: Path, pcaps: Path, output: Path, cfg: dict, feature_cache: Path) -> dict:
    runs = assemble(manifests, pcaps, cfg)
    records = {"cic": [], "temporal": [], "combined": []}
    excluded = []
    for run in runs:
        traffic = run["traffic"]
        offset = traffic["clock"]["offset"]
        uncertainty = traffic["clock"]["uncertainty"]
        # Quiet boundaries are outside these complete observation windows.
        start = math.ceil(run["start"] + 1.25 + uncertainty)
        stop = run["end"] - 1.25 - uncertainty
        count = max(0, int((stop - start) // 10))
        buckets = [[] for _ in range(count)]
        bad = set()
        operations = {}
        for op in traffic["operations"]:
            if not op.get("success") or "src_port" not in op:
                continue
            key = (op["src_ip"], op["src_port"], op["dst_ip"], op["dst_port"], 6)
            operations.setdefault(key, []).append(op)
        with PcapReader(str(pcaps / run["capture_file"])) as reader:
            for packet in reader:
                t = float(packet.time)
                index = int((t - start) // 10)
                if t < start or not 0 <= index < count:
                    continue
                key = packet_key(packet)
                if key is None:
                    bad.add(index)
                    continue
                reverse = (key[2], key[3], key[0], key[1], key[4])
                matches = operations.get(key, operations.get(reverse, []))
                # TCP tails may follow the user's operation; cap at the scenario boundary.
                matches = [
                    op
                    for op in matches
                    if epoch(op["start"]) + offset - uncertainty
                    <= t
                    <= epoch(op["end"]) + offset + 2 + uncertainty
                ]
                if len(matches) != 1:
                    bad.add(index)
                else:
                    buckets[index].append(packet)
        for index, packets in enumerate(buckets):
            oid = f"{run['experiment_id']}_{index:04d}"
            if index in bad or not packets:
                excluded.append(dict(observation_id=oid, reason="mixed_ambiguous_or_empty"))
                continue
            meta = dict(
                experiment_id=run["experiment_id"],
                scenario=run["scenario"],
                label=run["label"],
                observation_id=oid,
                seed=traffic["random_seed"],
                profile=traffic.get("profile", "mixed"),
            )
            cache = feature_cache / oid
            cache.mkdir(parents=True, exist_ok=True)
            pcap = cache / "window.pcap"
            if pcap.exists():
                raise ValueError("Window cache exists; use a fresh --feature-cache")
            with PcapWriter(str(pcap), sync=True) as writer:
                for packet in packets:
                    writer.write(packet)
            csv = extract_one(pcap, cache)
            flows = read_features(csv).drop(columns=list(IDENTIFIERS))
            measurements = {"cic_flow_count": len(flows)}
            for col in flows:
                values = pd.to_numeric(flows[col], errors="raise").replace(
                    [np.inf, -np.inf], np.nan
                )
                for name in ["sum", "mean", "std", "min", "max"]:
                    measurements[f"cic_{col}_{name}"] = getattr(values, name)()
            custom = {
                f"temporal_{k}": v
                for k, v in temporal(packets, traffic["generator_ip"], start + index * 10).items()
            }
            records["cic"].append({**measurements, **meta})
            records["temporal"].append({**custom, **meta})
            records["combined"].append({**measurements, **custom, **meta})
    output.mkdir(parents=True, exist_ok=True)
    save_json(output / "quarantine.json", excluded)
    if not records["combined"]:
        raise ValueError("No complete, unambiguous windows; collect longer runs")
    for representation, rows in records.items():
        frame = pd.DataFrame(rows)
        path = output / f"{representation}.csv"
        frame.to_csv(path, index=False)
        save_json(
            path.with_suffix(".schema.json"),
            dict(
                features=[c for c in frame if c not in META],
                dataset_sha256=digest(path),
                representation=representation,
                window_seconds=10,
                provenance=runs,
                observation_ids=frame.observation_id.tolist(),
            ),
        )
    # Default user workflow trains combined window measurements.
    save_json(
        output / "statistics.json",
        dict(
            windows=len(records["combined"]),
            runs=len(runs),
            excluded=len(excluded),
            representations=list(records),
        ),
    )
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifests", type=Path, default=ROOT / "data/manifests")
    parser.add_argument("--pcaps", type=Path, default=ROOT / "data/pcaps")
    parser.add_argument("--output", type=Path, default=ROOT / "data/processed")
    parser.add_argument("--feature-cache", type=Path, default=ROOT / "data/window_features")
    args = parser.parse_args()
    build(args.manifests, args.pcaps, args.output, load_config(), args.feature_cache)


if __name__ == "__main__":
    cli_entry(main)
