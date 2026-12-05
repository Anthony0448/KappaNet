"""Tiny HTTP endpoint. Every response reports Ubuntu's Unix clock in seconds."""
import argparse
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from lab import PORT, RECEIVER

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        payload = f"{time.time():.6f}\n".encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        pass

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default=RECEIVER)
    args = p.parse_args()
    with HTTPServer((args.bind, PORT), Handler) as server:
        print(f"Serving http://{args.bind}:{PORT}/ (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
