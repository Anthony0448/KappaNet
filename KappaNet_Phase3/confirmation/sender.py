"""Run only on the Kali VM. One fresh local HTTP connection per request."""
import http.client
import random
import socket
import sys
import time

HOST = "192.168.64.8"
PROFILES = ["idle", "steady", "irregular", "short_cluster", "repeated_cluster"]


def offsets(profile, rng):
    n = rng.choice([8, 12, 16, 20])
    if profile == "idle":
        return []
    if profile == "steady":
        return [0.3 + i * 9 / n for i in range(n)]
    if profile == "irregular":
        return sorted(rng.uniform(0.3, 9.3) for _ in range(n))
    start = rng.uniform(0.4, 1.3)
    if profile == "short_cluster":
        return sorted([start + rng.uniform(0, 0.45) for _ in range(n // 2)]
                      + [rng.uniform(2.2, 9.2) for _ in range(n - n // 2)])
    return sorted(start + (i % 2) * 4 + rng.uniform(0, 0.45) for i in range(n))


def main(seed, repeats):
    rng = random.Random(seed)
    profiles = PROFILES * repeats
    rng.shuffle(profiles)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as marker:
        for index, profile in enumerate(profiles):
            times = offsets(profile, rng)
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
    main(int(sys.argv[1]), int(sys.argv[2]))
