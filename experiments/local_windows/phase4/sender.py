"""Streamed to Kali over SSH. Sends bounded benign HTTP GETs and UDP markers."""
import base64
import http.client
import json
import socket
import sys
import time
from contextlib import closing


def emit(**fields):
    print(json.dumps({"unix_time": time.time(), **fields}), flush=True)


def mark(sock, plan, index):
    for attempt in range(1, plan["marker_attempts"] + 1):
        payload = f"K4,{plan['seed']},{index},{attempt}".encode()
        sent = time.monotonic()
        deadline = sent + plan["marker_ack_timeout"]
        sock.send(payload)
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                reply = sock.recv(128)
            except TimeoutError:
                break
            except ConnectionRefusedError as error:
                raise RuntimeError(f"Ubuntu refused marker {index} on UDP {plan['endpoints']['marker']}") from error
            if reply == b"ACK," + payload:
                started = time.monotonic()
                emit(marker=index, attempt=attempt, ack_rtt=started - sent)
                return started
    raise RuntimeError(f"No Ubuntu acknowledgment for marker {index} on UDP {plan['endpoints']['marker']}")


def run(plan):
    endpoints = plan["endpoints"]
    src, dst = endpoints["src"], endpoints["dst"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as marker:
        marker.bind((src, 0))
        marker.connect((dst, endpoints["marker"]))
        for window in plan["windows"]:
            index = window["window"]
            start = mark(marker, plan, index)
            for number, offset in enumerate(window["offsets"]):
                time.sleep(max(0, start + offset - time.monotonic()))
                actual = time.monotonic() - start
                if actual - offset > 0.20:
                    raise RuntimeError(f"Window {index} request {number} exceeded 200 ms schedule tolerance")
                with closing(http.client.HTTPConnection(
                    dst, endpoints["http"], timeout=1, source_address=(src, 0)
                )) as client:
                    client.request("GET", "/probe", headers={"Connection": "close"})
                    response = client.getresponse()
                    body = response.read()
                    if response.status != 200 or body != b"KappaNet Phase 4\n":
                        raise RuntimeError(f"Unexpected HTTP response in window {index}: {response.status}")
                emit(window=index, request=number, scheduled=offset, actual=actual,
                     status=response.status)
            if time.monotonic() - start >= plan["window_ns"] / 1e9:
                raise RuntimeError(f"Workload overran window {index}")
            emit(window=index, requests=len(window["offsets"]))
            time.sleep(max(0, start + plan["cadence"] - time.monotonic()))
        mark(marker, plan, "end")
        emit(complete=plan["session"])


if __name__ == "__main__":
    run(json.loads(base64.b64decode(sys.argv[1], validate=True)))
