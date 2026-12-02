"""Disposable bounded HTTP service, bound to the configured victim address."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from lab.common import ROOT, cli_entry, load_config, network_check, utc_now


class LabHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], log_path: Path):
        self.slots = threading.BoundedSemaphore(16)
        self.log_lock = threading.Lock()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.event_log = log_path
        super().__init__(address, Handler)

    def process_request(self, request, client_address) -> None:
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        request.settimeout(3)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "KappaNetLab/0.2"

    def do_GET(self) -> None:
        sizes = {
            "/": 1024,
            "/small": 256,
            "/medium": 32768,
            "/health": 2,
            "/file": 65536,
            "/time": 0,
        }
        status = 200 if self.path in sizes else 404
        body = b"OK" if self.path == "/health" else b"x" * sizes.get(self.path, 0)
        if self.path == "/time":
            body = json.dumps({"epoch": time.time()}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass
        event = {
            "timestamp": utc_now(),
            "client_ip": self.client_address[0],
            "client_port": self.client_address[1],
            "path": self.path[:256],
            "status": status,
            "response_bytes": len(body),
        }
        with self.server.log_lock, self.server.event_log.open("a") as out:
            out.write(json.dumps(event) + "\n")

    def log_message(self, format: str, *args) -> None:
        logging.debug(format, *args)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    args = parser.parse_args()
    cfg = load_config(args.config)
    network_check(cfg, "victim")
    with LabHTTPServer(
        (cfg["lab"]["victim_ip"], cfg["http"]["port"]), ROOT / "runtime/http_requests.jsonl"
    ) as server:

        def stop(*_) -> None:
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        logging.info("HTTP service listening on %s", server.server_address)
        server.serve_forever(poll_interval=0.2)


if __name__ == "__main__":
    cli_entry(main)
