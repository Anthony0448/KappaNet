import argparse
import csv
from collections import defaultdict
from pathlib import Path

NS_PER_SECOND = 1_000_000_000

FEATURES = [
    "connection_attempts",
    "unique_dest_ips",
    "unique_dest_ports",
]


def summarize(events):
    """Shared feature calculation for recorded and live windows."""
    return {
        "connection_attempts": len(events),
        "unique_dest_ips": len({e["dst_ip"] for e in events}),
        "unique_dest_ports": len({int(e["dst_port"]) for e in events}),
    }


def extract_windows(path, window_seconds=10):
    with path.open(newline="") as file:
        reader = csv.DictReader(file)
        expected = ["kind", "boot_ns", "pid", "dst_ip", "dst_port"]

        if reader.fieldnames != expected:
            raise ValueError("Unexpected collector CSV header")

        rows = list(reader)

    for row in rows:
        if row["kind"] not in {"heartbeat", "connect"}:
            raise ValueError(f"Unexpected collector output: {row}")
        row["boot_ns"] = int(row["boot_ns"])

    heartbeats = [
        row["boot_ns"] for row in rows
        if row["kind"] == "heartbeat"
    ]

    if len(heartbeats) < 2:
        raise ValueError("Record longer: fewer than two heartbeats")

    for previous, current in zip(heartbeats, heartbeats[1:]):
        gap = current - previous
        if gap <= 0 or gap > 3 * NS_PER_SECOND:
            raise ValueError("Heartbeat gap or clock reversal; inspect recording")

    # Anchor windows to the first heartbeat.
    start = heartbeats[0]
    width = window_seconds * NS_PER_SECOND
    window_count = (heartbeats[-1] - start) // width
    end = start + window_count * width

    buckets = defaultdict(list)

    for row in rows:
        if row["kind"] == "connect" and start <= row["boot_ns"] < end:
            index = (row["boot_ns"] - start) // width
            buckets[index].append(row)

    windows = []

    for index in range(window_count):
        window_start = start + index * width

        windows.append({
            "window_start_ns": window_start,
            "window_end_ns": window_start + width,
            **summarize(buckets[index]),
        })

    return windows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    windows = extract_windows(args.input)

    if not windows:
        raise SystemExit("No complete 10-second windows; record longer")

    args.output.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open("w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["window_start_ns", "window_end_ns", *FEATURES],
        )
        writer.writeheader()
        writer.writerows(windows)

    print(f"Saved {len(windows)} complete windows to {args.output}")

    for window in windows[:5]:
        print(window)


if __name__ == "__main__":
    main()
