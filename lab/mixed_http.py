"""Bounded disposable HTTP/1.1 service; isolated from the historical HTTP server."""

import asyncio
import json
import time
from urllib.parse import parse_qs, urlsplit


class HTTPService:
    def __init__(self, ip, port, folder, user, password):
        self.ip, self.port, self.folder = ip, port, folder
        self.user, self.password = user, password
        self.slots = asyncio.Semaphore(32)
        self.tasks = set()

    async def start(self):
        self.server = await asyncio.start_server(self.handle, self.ip, self.port, limit=16384)
        return self

    def event(self, peer, kind, **fields):
        with (self.folder / "http.jsonl").open("a") as out:
            out.write(
                json.dumps({"epoch": time.time(), "peer": peer, "event": kind, **fields}) + "\n"
            )

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        peer = writer.get_extra_info("peername")
        if self.slots.locked():
            self.event(peer, "connection_limit")
            writer.close()
            self.tasks.discard(task)
            return
        try:
            async with self.slots:
                for _ in range(40):
                    phase = "headers"
                    began = time.monotonic()
                    try:
                        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 12)
                        lines = raw.decode("iso-8859-1").split("\r\n")
                        method, target, _ = lines[0].split(" ", 2)
                        headers = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
                        headers = {k.lower(): v.strip() for k, v in headers.items()}
                        length = int(headers.get("content-length", "0"))
                        if not 0 <= length <= 8192:
                            raise ValueError("Invalid body length")
                        phase = "body"
                        body = await asyncio.wait_for(reader.readexactly(length), 12)
                    except asyncio.IncompleteReadError as exc:
                        if exc.partial or phase == "body":
                            self.event(
                                peer,
                                "incomplete_" + phase,
                                bytes_observed=len(exc.partial),
                                seconds=time.monotonic() - began,
                            )
                        break
                    except asyncio.TimeoutError:
                        self.event(peer, "timeout_" + phase, seconds=time.monotonic() - began)
                        break
                    path = urlsplit(target).path
                    status, response = 200, b"OK"
                    evidence = {}
                    if path == "/login" and method == "POST":
                        credentials = json.loads(body)
                        valid = (
                            credentials.get("username") == self.user
                            and credentials.get("password") == self.password
                        )
                        status = 200 if valid else 401
                        evidence["authenticated"] = valid
                    elif path == "/reflect":
                        response = (
                            parse_qs(urlsplit(target).query).get("q", [""])[0].encode()[:2048]
                        )
                        evidence["reflected"] = True
                    elif path == "/medium":
                        response = b"x" * 32768
                    elif path == "/file":
                        response = b"x" * 65536
                    elif path == "/small":
                        response = b"x" * 256
                    keepalive = headers.get("connection", "").lower() == "keep-alive"
                    self.event(
                        peer,
                        "request",
                        method=method,
                        path=path,
                        status=status,
                        keepalive=keepalive,
                        cache_bypass="no-cache" in headers.get("cache-control", ""),
                        response_bytes=len(response),
                        seconds=time.monotonic() - began,
                        **evidence,
                    )
                    writer.write(
                        f"HTTP/1.1 {status} Lab\r\nContent-Length: {len(response)}\r\nContent-Type: text/html\r\nConnection: {'keep-alive' if keepalive else 'close'}\r\n\r\n".encode()
                        + response
                    )
                    await asyncio.wait_for(writer.drain(), 2)
                    if not keepalive:
                        break
        except (OSError, ValueError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            self.event(peer, "protocol_error")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            self.tasks.discard(task)

    async def close(self):
        self.server.close()
        await self.server.wait_closed()
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*list(self.tasks), return_exceptions=True)
