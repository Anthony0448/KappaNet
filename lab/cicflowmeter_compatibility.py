"""Offline packet fixtures and measurement checks for the pinned Java extractor.

These synthetic packets are calculation tests, never labeled research traffic.
Physical packet statistics and documented legacy conventions are separate oracles.
Neither establishes equivalence with the CSVs used to train the saved models.
"""

from __future__ import annotations

import argparse
import math
import platform
import statistics
import traceback
from decimal import Decimal
from pathlib import Path

import pandas as pd

from lab.archive_validation import file_sha256
from lab.common import save_json, utc_now, versions
from lab.extraction import EXTRACTOR_VERSION, extract_one, extractor_command, read_features
from lab.schema import CIC_FEATURES

BASE_MICROSECONDS = 1_767_225_600_000_000  # 2026-01-01T00:00:00Z
SOURCE = (
    "https://github.com/ahlashkari/CICFlowMeter/blob/"
    f"{EXTRACTOR_VERSION}/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java"
)
LEGACY_NOTES = {
    "subflow": "Counts only gaps strictly above one second; zero before the first gap. "
    "Payload/packet totals are divided by that gap count using integer division.",
    "packet_length": "The initial payload enters aggregate length statistics twice.",
    "directional_flags": "Directional PSH/URG counters record only the initial packet.",
    "down_up_ratio": "Backward/forward packet ratio uses integer division.",
    "act_data_pkt_fwd": "The initial packet is excluded from the forward data-packet count.",
}


def fixture_specs():
    """Fixed integer timestamps make the strict one-second boundary reproducible."""

    def case(name, times, senders, lengths, flags, description):
        return {
            "case": name,
            "description": description,
            "packets": [
                {"offset_microseconds": t, "sender": s, "payload_bytes": n, "flags": f}
                for t, s, n, f in zip(times, senders, lengths, flags, strict=True)
            ],
        }

    base = (
        [0, 100_000, 200_000, 300_000, 400_000, 500_000],
        ["client", "server", "client", "client", "server", "client"],
        [0, 0, 0, 10, 30, 0],
        ["S", "SA", "A", "PA", "PA", "A"],
    )
    cases = [case("bidirectional", *base, "TCP handshake, request and response; EOF flush.")]
    reversed_base = (
        base[0],
        ["server" if s == "client" else "client" for s in base[1]],
        base[2],
        base[3],
    )
    cases.append(
        case(
            "reversed_initiator",
            *reversed_base,
            "The first sender is the server endpoint; forward follows the initiator.",
        )
    )
    cases.append(
        case(
            "initial_payload",
            [0, 100_000, 200_000, 300_000],
            ["client", "server", "client", "server"],
            [12, 20, 8, 0],
            ["PA", "PA", "PA", "A"],
            "Capture begins with data; exposes initial-payload accounting.",
        )
    )
    for name, gap in [
        ("gap_below_one_second", 999_999),
        ("gap_exactly_one_second", 1_000_000),
        ("gap_above_one_second", 1_000_001),
    ]:
        cases.append(
            case(
                name,
                [0, 200_000, 200_000 + gap, 400_000 + gap],
                ["client", "server", "client", "server"],
                [0, 20, 10, 0],
                ["S", "PA", "PA", "A"],
                f"One internal gap of exactly {gap} microseconds.",
            )
        )
    cases.append(
        case(
            "multiple_long_gaps",
            [0, 200_000, 1_400_001, 2_600_002, 2_800_002],
            ["client", "server", "client", "server", "client"],
            [0, 20, 10, 7, 5],
            ["S", "PA", "PA", "PA", "PA"],
            "Two long gaps; odd payload totals expose integer division.",
        )
    )
    cases.append(
        case(
            "tcp_closure",
            [*base[0], 600_000, 700_000],
            [*base[1], "client", "server"],
            [*base[2], 0, 0],
            [*base[3], "FA", "FA"],
            "Both FIN packets close one flow; no following ACK creates another flow.",
        )
    )
    return cases


def endpoint(sender):
    return (
        ("192.168.56.2", 40000, "02:00:00:00:00:02", 4096)
        if sender == "client"
        else ("192.168.56.3", 8000, "02:00:00:00:00:03", 8192)
    )


def write_fixture(spec, path):
    """Write Ethernet/IPv4/TCP PCAP only; no socket or packet-send API is used."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    from scapy.utils import PcapWriter

    sequence = {"client": 1000, "server": 2000}
    with PcapWriter(str(path), linktype=1, endianness="<", nano=False, sync=True) as writer:
        for index, item in enumerate(spec["packets"]):
            sender = item["sender"]
            other = "server" if sender == "client" else "client"
            src, sport, smac, window = endpoint(sender)
            dst, dport, dmac, _ = endpoint(other)
            packet = (
                Ether(src=smac, dst=dmac)
                / IP(src=src, dst=dst, id=index + 1)
                / TCP(
                    sport=sport,
                    dport=dport,
                    flags=item["flags"],
                    window=window,
                    seq=sequence[sender],
                    ack=sequence[other] if "A" in item["flags"] else 0,
                )
            )
            if item["payload_bytes"]:
                packet /= Raw(b"X" * item["payload_bytes"])
            packet.time = Decimal(BASE_MICROSECONDS + item["offset_microseconds"]) / 1_000_000
            writer.write(packet)
            sequence[sender] += (
                item["payload_bytes"] + int("S" in item["flags"]) + int("F" in item["flags"])
            )


def sample_stats(values):
    return {
        "min": min(values) if values else 0,
        "max": max(values) if values else 0,
        "mean": statistics.mean(values) if values else 0,
        "std": statistics.stdev(values) if len(values) > 1 else 0,
    }


def expectations(spec):
    """Calculate from the packet manifest, never from the extractor's measured output."""
    packets = spec["packets"]
    first = packets[0]["sender"]
    forward = [p for p in packets if p["sender"] == first]
    backward = [p for p in packets if p["sender"] != first]
    lengths = [p["payload_bytes"] for p in packets]
    times = [p["offset_microseconds"] for p in packets]
    gaps = [b - a for a, b in zip(times, times[1:])]
    duration = times[-1] - times[0]
    src, sport, _, window = endpoint(first)
    other = "server" if first == "client" else "client"
    dst, dport, _, back_window = endpoint(other)
    physical = {
        "flow_rows": 1,
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
        "protocol": 6,
        "timestamp": "01/01/2026 12:00:00 AM",
        "flow_duration": duration,
        "total_fwd_packets": len(forward),
        "total_backward_packets": len(backward),
        "flow_bytes_s": sum(lengths) * 1_000_000 / duration,
        "flow_packets_s": len(packets) * 1_000_000 / duration,
        "init_win_bytes_forward": window,
        "init_win_bytes_backward": back_window,
        "min_seg_size_forward": 20,
        "average_packet_size": statistics.mean(lengths),
        "down_up_ratio": len(backward) / len(forward),
        "packet_length_variance": statistics.variance(lengths),
        "act_data_pkt_fwd": sum(p["payload_bytes"] > 0 for p in forward),
    }
    physical.update({f"flow_iat_{k}": v for k, v in sample_stats(gaps).items()})
    for name, group in (("fwd", forward), ("bwd", backward)):
        sizes = [p["payload_bytes"] for p in group]
        group_times = [p["offset_microseconds"] for p in group]
        iats = [b - a for a, b in zip(group_times, group_times[1:])]
        physical.update({f"{name}_packet_length_{k}": v for k, v in sample_stats(sizes).items()})
        physical.update({f"{name}_iat_{k}": v for k, v in sample_stats(iats).items()})
        physical[f"{name}_iat_total"] = sum(iats)
        physical[f"{name}_header_length"] = 20 * len(group)
        physical[f"{name}_packets_s"] = len(group) * 1_000_000 / duration
        physical[f"avg_{name}_segment_size"] = statistics.mean(sizes)
        physical[f"{name}_psh_flags"] = sum("P" in p["flags"] for p in group)
        physical[f"{name}_urg_flags"] = sum("U" in p["flags"] for p in group)
    physical["total_length_of_fwd_packets"] = sum(p["payload_bytes"] for p in forward)
    physical["total_length_of_bwd_packets"] = sum(p["payload_bytes"] for p in backward)
    for key, value in sample_stats(lengths).items():
        physical[
            {"min": "min_packet_length", "max": "max_packet_length"}.get(
                key, f"packet_length_{key}"
            )
        ] = value
    for name, flag in [
        ("fin", "F"),
        ("syn", "S"),
        ("rst", "R"),
        ("psh", "P"),
        ("ack", "A"),
        ("urg", "U"),
        ("cwe", "C"),
        ("ece", "E"),
    ]:
        physical[f"{name}_flag_count"] = sum(flag in p["flags"] for p in packets)

    pinned = dict(physical)
    notes = {}
    # A separately identified legacy oracle records quirks; it is not a correction policy.
    extra_lengths = [lengths[0], *lengths]
    for key, value in sample_stats(extra_lengths).items():
        field = {"min": "min_packet_length", "max": "max_packet_length"}.get(
            key, f"packet_length_{key}"
        )
        pinned[field] = value
        notes[field] = "packet_length"
    pinned["packet_length_variance"] = statistics.variance(extra_lengths)
    pinned["average_packet_size"] = sum(extra_lengths) / len(packets)
    notes.update(dict.fromkeys(["packet_length_variance", "average_packet_size"], "packet_length"))
    pinned["down_up_ratio"] = len(backward) // len(forward)
    notes["down_up_ratio"] = "down_up_ratio"
    pinned["act_data_pkt_fwd"] -= int(lengths[0] > 0)
    notes["act_data_pkt_fwd"] = "act_data_pkt_fwd"
    for direction in ("fwd", "bwd"):
        for suffix, flag in (("psh_flags", "P"), ("urg_flags", "U")):
            field = f"{direction}_{suffix}"
            pinned[field] = int(flag in packets[0]["flags"]) if direction == "fwd" else 0
            notes[field] = "directional_flags"
    long_gaps = sum(g > 1_000_000 for g in gaps)
    for direction, group in (("fwd", forward), ("bwd", backward)):
        for suffix, total in (
            ("packets", len(group)),
            ("bytes", sum(p["payload_bytes"] for p in group)),
        ):
            field = f"subflow_{direction}_{suffix}"
            pinned[field] = total // long_gaps if long_gaps else 0
            notes[field] = "subflow"
    return {
        "physical": physical,
        "pinned": pinned,
        "legacy_notes": notes,
        "gaps_above_one_second": long_gaps,
        "bursts_including_initial": long_gaps + 1,
    }


def build_fixtures(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    specs = fixture_specs()
    for spec in specs:
        destination = output / f"{spec['case']}.pcap"
        write_fixture(spec, destination)
        spec["pcap_sha256"] = file_sha256(destination)
        spec["expectations"] = expectations(spec)
    save_json(
        output / "packet_specs.json",
        {
            "synthetic": True,
            "transmitted": False,
            "base_microseconds": BASE_MICROSECONDS,
            "cases": specs,
        },
    )
    return specs


def matches(actual, expected):
    if isinstance(expected, str):
        return str(actual) == expected
    try:
        return math.isfinite(float(actual)) and math.isclose(
            float(actual), expected, rel_tol=1e-9, abs_tol=1e-6
        )
    except (TypeError, ValueError):
        return False


def compare(spec, frame):
    oracle = spec["expectations"]
    measured = {"flow_rows": len(frame)}
    if len(frame) == 1:
        measured.update(frame.iloc[0].to_dict())
    rows = []
    for feature, expected in oracle["pinned"].items():
        actual = measured.get(feature)
        ordinary = oracle["physical"].get(feature)
        pinned_match = matches(actual, expected)
        physical_match = matches(actual, ordinary) if ordinary is not None else None
        note = oracle["legacy_notes"].get(feature)
        status = "matches" if pinned_match else "unexpected_difference"
        if pinned_match and note and physical_match is not True:
            status = "documented_upstream_behavior"
        rows.append(
            {
                "case": spec["case"],
                "measurement": feature,
                "observed": actual,
                "physical_expected": ordinary,
                "pinned_expected": expected,
                "physical_match": physical_match,
                "pinned_match": pinned_match,
                "status": status,
                "note": LEGACY_NOTES.get(note, ""),
            }
        )
    return rows


def publish(output, specs, comparisons, installation, error=None):
    unexpected = sum(row["status"] == "unexpected_difference" for row in comparisons)
    documented = sum(row["status"] == "documented_upstream_behavior" for row in comparisons)
    checked = sorted({k for s in specs for k in s["expectations"]["pinned"] if k in CIC_FEATURES})
    completed = sorted({row["case"] for row in comparisons})
    status = (
        "error"
        if error
        else "unexpected_differences"
        if unexpected
        else "documented_differences"
        if documented
        else "passed"
    )
    report = {
        "format": "kappanet-controlled-extractor-v1",
        "created": utc_now(),
        "status": status,
        "native_execution": "failed" if error else "completed",
        "versions": versions(),
        "suite_sha256": file_sha256(Path(__file__)),
        "extractor_installation": installation,
        "extractor_source": SOURCE,
        "synthetic": True,
        "external_datasets_used": False,
        "original_csv_equivalence": "not_established",
        "cases": len(specs),
        "completed_cases": completed,
        "comparisons": len(comparisons),
        "unexpected_differences": unexpected,
        "documented_behaviors": documented,
        "checked_model_features": checked,
        "unchecked_model_features": sorted(set(CIC_FEATURES) - set(checked)),
        "numeric_tolerance": {"relative": 1e-9, "absolute": 1e-6},
        "legacy_conventions": LEGACY_NOTES,
        "error": error,
        "limitations": [
            "Synthetic calculation checks are not training-export parity or detection validation.",
            "Payload lengths exclude Ethernet/IP/TCP headers; TCP header sizes are checked separately.",
            "Physical expectations count each packet once. The separate pinned oracle documents "
            "legacy behavior, without asserting which convention the training CSVs used.",
            "Subflow conventions require a definition: only the pinned implementation is asserted. "
            "Bursts including the initial group are recorded for context, not used to rewrite features.",
            "The unchecked feature list identifies measurements these cases do not validate.",
            "No models, thresholds, capture archives or extractor calculations were changed.",
        ],
    }
    save_json(output / "compatibility.json", report)
    pd.DataFrame(
        comparisons,
        columns=[
            "case",
            "measurement",
            "observed",
            "physical_expected",
            "pinned_expected",
            "physical_match",
            "pinned_match",
            "status",
            "note",
        ],
    ).to_csv(output / "comparisons.csv", index=False)
    lines = [
        "Controlled Java CICFlowMeter calculation checks",
        "",
        f"Status: {status}",
        f"Native execution: {report['native_execution']}",
        f"Completed cases: {len(completed)}/{len(specs)}",
        f"Unexpected differences: {unexpected}; documented behaviors: {documented}",
        f"Model features checked: {len(checked)}/{len(CIC_FEATURES)}",
        "",
        "Subflow explanation: " + LEGACY_NOTES["subflow"],
        "A gap of exactly 1,000,000 microseconds does not increment the counter.",
        "This explains possible zero values; it does not establish training compatibility.",
        "",
        "Documented conventions:",
        *[f"- {k}: {v}" for k, v in LEGACY_NOTES.items()],
        "",
        "Differences and subflow observations:",
    ]
    for row in comparisons:
        if row["status"] != "matches" or row["measurement"].startswith("subflow_"):
            lines.append(
                f"- {row['case']} / {row['measurement']}: {row['status']}; "
                f"observed={row['observed']}, physical={row['physical_expected']}, "
                f"pinned={row['pinned_expected']}"
            )
    lines.extend(
        [
            "",
            "Limitations:",
            *[f"- {s}" for s in report["limitations"]],
            "",
            "Pinned source: " + SOURCE,
        ]
    )
    if error:
        lines.extend(["", "Native failure: " + error, "See traceback.txt for the full exception."])
    (output / "report.txt").write_text("\n".join(lines) + "\n")
    save_json(
        output / "checksums.json",
        {
            str(p.relative_to(output)): file_sha256(p)
            for p in sorted(output.rglob("*"))
            if p.is_file() and p.name != "checksums.json"
        },
    )
    return report


def run(output):
    output = Path(output)
    if output.exists():
        raise ValueError("Compatibility output exists; choose a fresh output directory")
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise ValueError("Controlled native extraction requires Linux x86_64")
    output.mkdir(parents=True)
    specs, comparisons, installation = [], [], None
    try:
        specs = build_fixtures(output / "fixtures")
        _, installation = extractor_command()
        if not installation.get("native_verified"):
            raise ValueError("Java installation must pass its native library probe first")
        for spec in specs:
            pcap = output / "fixtures" / f"{spec['case']}.pcap"
            extracted = extract_one(pcap, output / "extractions" / spec["case"])
            comparisons.extend(compare(spec, read_features(extracted)))
            if file_sha256(pcap) != spec["pcap_sha256"]:
                raise ValueError("Synthetic fixture changed during extraction")
    except Exception as error:
        (output / "traceback.txt").write_text(traceback.format_exc())
        publish(output, specs, comparisons, installation, error=f"{type(error).__name__}: {error}")
        raise
    return publish(output, specs, comparisons, installation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = run(args.output)
    print(f"Controlled checks: {report['status']}; report: {args.output / 'report.txt'}")


if __name__ == "__main__":
    main()
