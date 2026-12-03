"""Run only on the Kali VM. One fresh local HTTP connection per request."""
import http.client
import random
import socket
import sys
import time

HOST = "192.168.64.8"
PROFILES = ["idle", "steady", "irregular", "short_cluster", "benign_multiple", "repeated_cluster"]


def offsets(profile, rng, challenge=False):
    # Challenge settings shift volume, spacing, duration and start position.
    volumes = [6, 10, 18, 24] if challenge else [8, 12, 16, 20]
    n = rng.choice(volumes)
    if profile == "idle":
        return []
    if profile == "steady":
        return [0.25 + i * 9 / n for i in range(n)]
    if profile == "irregular":
        return sorted(rng.uniform(0.25, 9.25) for _ in range(n))
    if profile == "short_cluster":
        start = rng.uniform(0.3, 3)
        return sorted([start + rng.uniform(0, 0.6) for _ in range(n // 2)]
                      + [rng.uniform(0.25, 9.25) for _ in range(n - n // 2)])
    groups = rng.choice([2, 3])
    if profile == "benign_multiple":
        # Several broader, irregular activity clusters, labeled ordinary.
        centers = sorted(rng.sample([0.8, 2.7, 4.6, 6.5, 8.2], groups))
        width = rng.uniform(0.8, 1.4)
        return sorted(min(9.5, max(0.2, centers[i % groups] +
                                 rng.uniform(-width / 2, width / 2))) for i in range(n))
    start = rng.uniform(0.3, 1.8 if challenge else 1.2)
    spacing = rng.uniform(2.0, 3.3) if challenge else rng.uniform(2.7, 3.7)
    width = rng.uniform(0.45, 0.8) if challenge else rng.uniform(0.15, 0.5)
    return sorted(start + (i % groups) * spacing + rng.uniform(0, width) for i in range(n))


def main(seed, repeats, challenge=False):
    rng = random.Random(seed)
    profiles = PROFILES * repeats
    rng.shuffle(profiles)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as marker:
        for index, profile in enumerate(profiles):
            times = offsets(profile, rng, challenge)
            marker.sendto(f"K2,{index},{profile},{len(times)}".encode(), (HOST, 18001))
            start = time.monotonic()
            for offset in times:
                time.sleep(max(0, start + offset - time.monotonic()))
                with_connection = http.client.HTTPConnection(HOST, 8000, timeout=2)
                try:
                    with_connection.request("GET", "/")
                    response = with_connection.getresponse()
                    response.read()
                    if response.status != 200:
                        raise RuntimeError(f"HTTP {response.status}")
                finally:
                    with_connection.close()
            if time.monotonic() - start >= 10:
                raise RuntimeError("Workload exceeded window")
            time.sleep(max(0, start + 10.5 - time.monotonic()))
        marker.sendto(b"K2,end", (HOST, 18001))


if __name__ == "__main__":
    main(int(sys.argv[1]), int(sys.argv[2]), len(sys.argv) > 3 and sys.argv[3] == "challenge")
