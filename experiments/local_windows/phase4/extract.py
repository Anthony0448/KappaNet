"""Read Phase 4 Ethernet PCAPs using integer nanosecond timestamps."""
import argparse
import json
import re
import socket
import struct
from bisect import bisect_left
from collections import Counter
from pathlib import Path

from plan import ROLE, WINDOW_NS

FORMATS = {bytes.fromhex(magic): (order, scale) for magic, order, scale in (
    ("d4c3b2a1", "<", 1000), ("a1b2c3d4", ">", 1000),
    ("4d3cb2a1", "<", 1), ("a1b23c4d", ">", 1),
)}
ADDRESSES = socket.inet_aton(ROLE["src"]) + socket.inet_aton(ROLE["dst"])


def observations(stream):
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in FORMATS:
        raise ValueError("Expected a classic Ethernet PCAP header")
    order, scale = FORMATS[header[:4]]
    snaplen, network = struct.unpack_from(order + "II", header, 16)
    if network != 1 or not snaplen:
        raise ValueError("Capture must use the private Ethernet interface")
    while record := stream.read(16):
        if len(record) != 16:
            raise ValueError("Truncated PCAP record header")
        second, fraction, captured, original = struct.unpack(order + "4I", record)
        if not 14 <= captured <= min(snaplen, 262144) or captured != original or fraction * scale >= 10**9:
            raise ValueError("Invalid or truncated packet record")
        frame = stream.read(captured)
        if len(frame) != captured:
            raise ValueError("Truncated PCAP frame")
        if frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if len(ip) < 20 or ip[12:20] != ADDRESSES:
            continue
        offset = (ip[0] & 15) * 4
        length = int.from_bytes(ip[2:4], "big")
        if not 20 <= offset <= length <= len(ip):
            raise ValueError("Invalid lab IPv4 packet length")
        if int.from_bytes(ip[6:8], "big") & 0x3FFF:
            raise ValueError("Fragmented lab IPv4 packet")
        transport = ip[offset:length]
        port = int.from_bytes(transport[2:4], "big")
        timestamp = second * 10**9 + fraction * scale
        if ip[9] == 6 and port == ROLE["http"]:
            if len(transport) < 20:
                raise ValueError("Truncated lab TCP header")
            if transport[13] & 0x12 == 0x02:
                yield timestamp, None
        elif ip[9] == 17 and port == ROLE["marker"]:
            if len(transport) < 8 or int.from_bytes(transport[4:6], "big") != len(transport):
                raise ValueError("Invalid lab UDP marker length")
            yield timestamp, transport[8:]


def read_session(stream, plan, capture_log, journal):
    if not re.search(r"^0 packets dropped by kernel\s*$", capture_log, re.M):
        raise ValueError("Capture log must report zero kernel drops")
    windows = plan["windows"]
    events = [json.loads(line) for line in journal.splitlines()]
    expected_journal = []
    for window in windows:
        index = window["window"]
        expected_journal.append({"marker": index})
        for number, offset in enumerate(window["offsets"]):
            expected_journal.append({"window": index, "request": number, "scheduled": offset, "status": 200})
        expected_journal.append({"window": index, "requests": window["volume"]})
    expected_journal.extend(({"marker": "end"}, {"complete": plan["session"]}))
    if len(events) != len(expected_journal) or any(
        not expected.items() <= actual.items() for expected, actual in zip(expected_journal, events)
    ):
        raise ValueError("Sender journal does not match the completed schedule")
    if any(not -0.001 <= event["actual"] - event["scheduled"] <= 0.20
           for event in events if "request" in event):
        raise ValueError("Sender timing exceeded the schedule tolerance")

    acknowledgments = [event for event in events if "marker" in event]
    for event in acknowledgments:
        if (type(event.get("attempt")) is not int or not 1 <= event["attempt"] <= plan["marker_attempts"]
                or not 0 <= event.get("ack_rtt", -1) <= plan["marker_ack_timeout"] + 0.05):
            raise ValueError(f"Invalid acknowledgment for marker {event['marker']}")
    expected_markers = [
        f"K4,{plan['seed']},{event['marker']},{event['attempt']}".encode()
        for event in acknowledgments
    ]
    allowed_markers = {
        f"K4,{plan['seed']},{event['marker']},{attempt}".encode()
        for event in acknowledgments for attempt in range(1, event["attempt"] + 1)
    }
    syns, markers = [], []
    for timestamp, marker in observations(stream):
        if marker is None:
            syns.append(timestamp)
        else:
            markers.append((timestamp, marker))
    first_seen = {}
    for timestamp, marker in markers:
        first_seen.setdefault(marker, timestamp)
    missing = [marker for marker in expected_markers if marker not in first_seen]
    unexpected = sorted(first_seen.keys() - allowed_markers)
    if missing or unexpected:
        raise ValueError(f"Marker capture mismatch ({len(markers)} packets recorded). "
                         f"Missing acknowledged markers: {missing}. Unexpected markers: {unexpected}.")
    anchors = [first_seen[marker] for marker in expected_markers]
    syns.sort()
    rows = []
    for i, window in enumerate(windows):
        start = anchors[i]
        if anchors[i + 1] - start < WINDOW_NS:
            raise ValueError(f"Window {i} overlaps the next marker, or the markers arrived out of order")
        left, right = bisect_left(syns, start), bisect_left(syns, start + WINDOW_NS)
        delta = [t - start for t in syns[left:right]]
        if len(delta) != window["volume"]:
            raise ValueError(f"Window {i}: expected {window['volume']} SYNs, saw {len(delta)}")
        rows.append({"session": plan["session"], "split": plan["split"], "seed": plan["seed"],
                     "window": i, "profile": window["profile"], "volume": window["volume"],
                     "template_id": window["template_id"], "start_ns": start,
                     "label": int(window["profile"] == "repeated_cluster"), "syn_ns": delta})
    if sum(len(row["syn_ns"]) for row in rows) != len(syns):
        raise ValueError("Matching SYNs occurred outside scheduled windows")
    return rows


def validate_run_session(directory, session):
    stem = directory / session
    plan = json.loads(stem.with_suffix(".schedule.json").read_text())
    journal = stem.with_suffix(".sender.jsonl").read_text()
    with stem.with_suffix(".pcap").open("rb") as stream:
        rows = read_session(stream, plan, stem.with_suffix(".tcpdump.log").read_text(), journal)
    retries = sum(event["attempt"] - 1 for event in map(json.loads, journal.splitlines())
                  if "marker" in event)
    return {"windows": len(rows), "syns": sum(row["volume"] for row in rows),
            "profiles": dict(Counter(row["profile"] for row in rows)), "drops": 0,
            "marker_retries": retries}


def print_markers(directory, session):
    """Inspect the raw capture without requiring a completed sender journal."""
    with (directory / f"{session}.pcap").open("rb") as stream:
        for time_ns, marker in observations(stream):
            if marker is not None:
                print(f"{time_ns} {marker!r}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("session")
    parser.add_argument("--markers", action="store_true", help="Print markers from any Phase 4 PCAP")
    args = parser.parse_args()
    if args.markers:
        print_markers(args.directory, args.session)
    else:
        print(json.dumps(validate_run_session(args.directory, args.session)))
