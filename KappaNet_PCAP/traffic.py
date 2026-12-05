"""Generate low-rate, single-service HTTP workloads and log intended window labels."""
import argparse
import http.client
import json
import math
import random
import time
from lab import PORT, RECEIVER, SENDER, SESSIONS, session_paths
from core import WINDOW

def request(host):
    # Allocate a new socket per request; bypass system HTTP proxies.
    connection = http.client.HTTPConnection(host, PORT, timeout=2)
    try:
        connection.request("GET", "/", headers={"Connection": "close"})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        return float(response.read(64))
    finally:
        connection.close()

def offsets(count, burst, rng):
    # All slots stay clear of the 10-second window edges.
    if burst:
        first = rng.choice([2.15, 4.15, 6.15])
        return [first + i * 0.075 for i in range(count)]
    width = 8 / count
    return [1 + (i + rng.uniform(0.05, 0.95)) * width for i in range(count)]

def block_counts(size, rng):
    # Each complete group has the same total-count distribution in every scenario.
    values = []
    while len(values) < size:
        group = [8, 12, 16, 20]
        rng.shuffle(group)
        values.extend(group)
    return values[:size]

def wait_until(deadline):
    time.sleep(max(0, deadline - time.monotonic()))

def run(session, root, host=RECEIVER):
    _, label, seed, blocks, length = SESSIONS[session]
    rng = random.Random(seed)
    path = session_paths(root, session)[2]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise SystemExit(f"{path} exists. Choose a fresh --root for the retake.")
    records = []
    for block in range(blocks):
        before = time.monotonic()
        remote_now = request(host)
        after = time.monotonic()
        if after - before > 0.5:
            raise RuntimeError("Clock probe round trip exceeded 0.5 s. Check VM load and retry.")
        offset = remote_now - (before + after) / 2
        # The clock probe falls outside the labeled interval. On later blocks,
        # leave a quiet gap after the previous block.
        first = math.ceil((remote_now + 2) / WINDOW) * WINDOW
        print(f"{session}: block {block+1}/{blocks}, Ubuntu epoch {first}, {length} windows", flush=True)
        for i, count in enumerate(block_counts(length, rng)):
            start = first + i * WINDOW
            stamps = []
            for delay in offsets(count, label == "attack", rng):
                wait_until(start + delay - offset)
                stamp = request(host)
                if not start <= stamp < start + WINDOW:
                    raise RuntimeError("Request landed in a different Ubuntu window. Retry with VMs awake.")
                stamps.append(stamp)
            records.append(dict(block=block+1, window_start=start, requests=count,
                                receiver_first=stamps[0], receiver_last=stamps[-1]))
        wait_until(first + length * WINDOW - offset + (12 if block+1 < blocks else 0))
    result = dict(session_id=session, src_ip=SENDER, dst_ip=host, port=PORT, seed=seed, windows=records)
    with path.open("x") as f:
        json.dump(result, f, indent=2)
    print(f"Saved {path} ({len(records)} complete windows). Wait 15 seconds before stopping collection.")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("session", choices=SESSIONS)
    p.add_argument("--root", default="schedules")
    a = p.parse_args()
    run(a.session, a.root)
