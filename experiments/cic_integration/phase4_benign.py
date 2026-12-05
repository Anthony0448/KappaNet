"""Score Phase 4 lab HTTP flows using the partner's unchanged CIC adapter and models."""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
from zipfile import ZipFile

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "local_windows/phase4"))
from archive import read_capture
from extract import FORMATS
from plan import ROLE, WINDOW_NS

TASKS = ("binary", "multiclass")
EXTRACTOR = "98a5ebad0df579cc8b43eedd3421b3ae87699901"
IDENTIFIERS = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tcp_packets(data, service_port):
    """Decode only complete, untagged IPv4 TCP between the two lab endpoints."""
    stream = io.BytesIO(data)
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in FORMATS:
        raise ValueError("Expected a classic Ethernet PCAP")
    endian, scale = FORMATS[header[:4]]
    if struct.unpack_from(endian + "I", header, 20)[0] != 1:
        raise ValueError("Unsupported link type for lab TCP replay")
    while record := stream.read(16):
        if len(record) != 16:
            raise ValueError("Truncated PCAP record header")
        seconds, fraction, captured, original = struct.unpack(endian + "4I", record)
        if captured != original or not 14 <= captured <= 262144 or fraction * scale >= 10**9:
            raise ValueError("Invalid captured frame size or timestamp")
        frame = stream.read(captured)
        if len(frame) != captured:
            raise ValueError("Truncated Ethernet frame")
        if frame[12:14] != b"\x08\x00":
            raise ValueError("Expected untagged IPv4 in the filtered lab capture")
        ip = frame[14:]
        if len(ip) < 20:
            raise ValueError("Truncated IPv4 header")
        src, dst = (socket.inet_ntoa(ip[start:start + 4]) for start in (12, 16))
        if {src, dst} != {ROLE["src"], ROLE["dst"]}:
            raise ValueError("Unexpected traffic between hosts outside the lab endpoints")
        ihl, total = (ip[0] & 15) * 4, int.from_bytes(ip[2:4], "big")
        if not 20 <= ihl <= total <= len(ip):
            raise ValueError("Invalid IPv4 lengths")
        transport = ip[ihl:total]
        if ip[9] == 17:
            if ((src, dst) != (ROLE["src"], ROLE["dst"]) or len(transport) < 8
                    or int.from_bytes(transport[2:4], "big") != ROLE["marker"]):
                raise ValueError("Unexpected UDP traffic")
            continue  # Phase 4 schedule markers are excluded from model input.
        if ip[9] != 6 or int.from_bytes(ip[6:8], "big") & 0x3FFF:
            raise ValueError("Expected complete IPv4 TCP packets")
        tcp = transport
        if len(tcp) < 20:
            raise ValueError("Invalid TCP length")
        sport, dport = struct.unpack_from("!HH", tcp)
        if service_port != (dport if src == ROLE["src"] else sport):
            raise ValueError("Unexpected TCP service port")
        tcp_len = (tcp[12] >> 4) * 4
        if not 20 <= tcp_len <= len(tcp):
            raise ValueError("Invalid TCP header length")
        ns = seconds * 10**9 + fraction * scale
        window = int.from_bytes(tcp[14:16], "big")
        yield src, dst, sport, dport, ns, tcp[13], window, tcp_len, len(tcp) - tcp_len


def replay(data, service_port, classpath, output):
    packets = list(tcp_packets(data, service_port))
    tsv = "".join("\t".join(map(str, (*packet[:4], packet[4] // 1000, *packet[5:]))) + "\n"
                  for packet in packets)
    proc = subprocess.run(["java", "-Duser.timezone=UTC", "-Duser.language=en",
                           "-Duser.country=US", "-cp", classpath, "ReplayTcp", str(output)],
                          input=tsv, text=True, capture_output=True, check=True)
    output.with_suffix(".log").write_text(proc.stderr)
    return packets


def verify_smoke(args, output, read_features, feature_names, cic_column):
    with ZipFile(args.smoke_capture) as capture, ZipFile(args.smoke_results) as native:
        native_name = next(name for name in native.namelist() if name.endswith(".pcap_Flow.csv"))
        original = output / "smoke_native.csv"
        original.write_bytes(native.read(native_name))
        comparison = output / "smoke_replay.csv"
        pcap_bytes = capture.read("traffic.pcap")
        packets = replay(pcap_bytes, 18080, args.java_classpath, comparison)
    with original.open(newline="") as stream:
        headers = next(csv.reader(stream))
    mapped = {cic_column(header): header for header in headers}
    mapping_rows = [{"model_index": index, "flowmeter_header": mapped[name], "model_feature": name}
                    for index, name in enumerate(feature_names, start=1)]
    pd.DataFrame(mapping_rows).to_csv(output / "feature_mapping.csv", index=False)
    native_rows = read_features(original)
    replay_rows = read_features(comparison)
    pd.testing.assert_frame_equal(native_rows.sort_values(IDENTIFIERS + ["flow_duration"]).reset_index(drop=True),
                                  replay_rows.sort_values(IDENTIFIERS + ["flow_duration"]).reset_index(drop=True),
                                  atol=1e-12, rtol=1e-12)
    return {"pcap_sha256": sha(pcap_bytes), "packet_count": len(packets),
            "matching_rows": len(native_rows), "matching_features": len(feature_names)}


def annotate(window_rows, packets, features):
    """Join row fragments to the connection's initial SYN, then the scheduled window."""
    anchors = [row["start_ns"] for row in window_rows]
    connections = defaultdict(list)
    observed = Counter()
    for src, _, sport, _, ns, flags, *_ in packets:
        if src != ROLE["src"] or flags & 0x12 != 2:
            continue
        i = bisect_right(anchors, ns) - 1
        if i < 0 or ns >= anchors[i] + WINDOW_NS:
            raise ValueError("Cannot unambiguously match this connection to a Phase 4 window")
        connections[sport].append((ns, window_rows[i]))
        observed[window_rows[i]["window"]] += 1
    for attempts in connections.values():
        attempts.sort(key=lambda entry: entry[0])
    if any(len({ns // 10**9 for ns, _ in attempts}) != len(attempts)
           for attempts in connections.values()):
        raise ValueError("Port reuse within a second exceeds the flow timestamp precision")
    if any(observed[row["window"]] != row["volume"] for row in window_rows):
        raise ValueError("Connection counts do not agree with the schedule")
    result = []
    for row in features.itertuples(index=False):
        port = row.src_port if row.src_ip == ROLE["src"] else row.dst_port
        timestamp = datetime.strptime(row.timestamp, "%d/%m/%Y %I:%M:%S %p").replace(tzinfo=timezone.utc)
        upper = int(timestamp.timestamp()) + 1
        attempts = connections[port]
        match = bisect_right(attempts, upper * 10**9 - 1, key=lambda entry: entry[0]) - 1
        if match < 0:
            raise ValueError("Exported flow starts before its connection SYN")
        start, scheduled = attempts[match]
        result.append({"session": scheduled["session"], "profile": scheduled["profile"],
                       "window": scheduled["window"], "volume": scheduled["volume"],
                       "kali_port": port, "connection_start_ns": start, "expected_label": "BENIGN"})
    if {(port, ns) for port, attempts in connections.items() for ns, _ in attempts} != {
        (row["kali_port"], row["connection_start_ns"]) for row in result
    }:
        raise ValueError("At least one scheduled connection has no exported flow")
    return pd.DataFrame(result)


def run(args):
    sys.path.insert(0, str(args.partner))
    from lab.extraction import EXTRACTOR_VERSION, read_features
    from lab.schema import CIC_FEATURES, cic_column

    if EXTRACTOR_VERSION != EXTRACTOR:
        raise ValueError("Partner branch uses a different extractor definition")
    model_paths = {task: args.partner / f"models/cicids_closedset_{task}/model.joblib" for task in TASKS}
    for model in model_paths.values():
        manifest = json.loads(model.with_name("training.json").read_text())
        if tuple(manifest["features"]) != CIC_FEATURES or len(set(CIC_FEATURES)) != 76:
            raise ValueError("Partner adapter and model feature order differ")
    stage, windows, manifest = read_capture(args.capture)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    smoke = verify_smoke(args, output, read_features, CIC_FEATURES, cic_column)
    labels, records, packet_counts = [], [], {}
    with ZipFile(args.capture) as captures:
        for session in manifest["sessions"]:
            raw = output / f"{session}_Flow.csv"
            packets = replay(captures.read(session + ".pcap"), ROLE["http"], args.java_classpath, raw)
            features = read_features(raw)
            if sum(features.total_fwd_packets + features.total_backward_packets) != len(packets):
                raise ValueError(f"Flow export did not account for every TCP packet in {session}")
            labels.append(annotate([row for row in windows if row["session"] == session], packets, features))
            records.append(features)
            packet_counts[session] = len(packets)
    annotation = pd.concat(labels, ignore_index=True)
    frame = pd.concat(records, ignore_index=True)
    normalized = output / "normalized_flows.csv"
    frame.to_csv(normalized, index=False)
    predictions = pd.concat([annotation, frame[IDENTIFIERS]], axis=1)
    for task, model in model_paths.items():
        destination = output / f"{task}_predictions.csv"
        subprocess.run([sys.executable, str(args.partner / "ml/cicids.py"), "predict",
                        "--model", str(model), "--input", str(normalized), "--output", str(destination)],
                       check=True)
        decisions = pd.read_csv(destination)["prediction"]
        if len(decisions) != len(predictions):
            raise ValueError("Prediction row count differs from extracted flow count")
        predictions[task] = decisions
    predictions.to_csv(output / "phase4_predictions.csv", index=False)
    groups = [("overall", "all", predictions)]
    for kind in ("session", "profile", "volume"):
        groups.extend((kind, key, part) for key, part in predictions.groupby(kind))
    summary = []
    connection_key = ["session", "kali_port", "connection_start_ns"]
    for kind, key, part in groups:
        for task in TASKS:
            alerted = part[task] != "BENIGN"
            summary.append({"group": kind, "value": key, "model": task, "flow_rows": len(part),
                            "flow_false_alarms": int(alerted.sum()),
                            "connections": len(part.drop_duplicates(connection_key)),
                            "connection_false_alarms": len(part[alerted].drop_duplicates(connection_key))})
    table = pd.DataFrame(summary)
    table.to_csv(output / "false_alarms.csv", index=False)
    metadata = {
        "stage": stage, "sessions": manifest["sessions"], "capture_sha256": sha(args.capture.read_bytes()),
        "partner_commit": subprocess.check_output(["git", "-C", str(args.partner), "rev-parse", "HEAD"],
                                                   text=True).strip(),
        "extractor_core_commit": EXTRACTOR, "packet_reader": "local IPv4 TCP PCAP replay, not native jNetPcap",
        "tcp_packets_by_session": packet_counts,
        "replay_source_sha256": {
            name: sha(Path(__file__).with_name(name).read_bytes())
            for name in ("phase4_benign.py", "ReplayTcp.java", "build_replay.sh")
        },
        "smoke_native_comparison": smoke,
        "model_sha256": {task: sha(model.read_bytes()) for task, model in model_paths.items()},
        "classes": {task: predictions[task].value_counts().to_dict() for task in TASKS},
    }
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(table[table.group == "overall"].to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "partner", "smoke-capture", "smoke-results", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--java-classpath", required=True)
    run(parser.parse_args())
