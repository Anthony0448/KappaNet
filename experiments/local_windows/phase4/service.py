"""Serve the fixed HTTP response and acknowledge UDP markers from Kali."""
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import BaseRequestHandler, UDPServer
from threading import Thread

from plan import HTTP_PORT, KALI, MARKER_PORT, UBUNTU


class Marker(BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        if self.client_address[0] == KALI and re.fullmatch(rb"K4,\d{5},(?:\d{1,2}|end),[1-3]", payload):
            sock.sendto(b"ACK," + payload, self.client_address)


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/probe":
            self.send_error(404)
            return
        body = b"KappaNet Phase 4\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with UDPServer((UBUNTU, MARKER_PORT), Marker) as udp, ThreadingHTTPServer((UBUNTU, HTTP_PORT), Probe) as server:
        Thread(target=udp.serve_forever, daemon=True).start()
        print(f"Listening on {UBUNTU} TCP {HTTP_PORT} and UDP {MARKER_PORT}", flush=True)
        server.serve_forever()
