"""Bounded HTTP workload clients; all targets are supplied by the paired coordinator."""

import asyncio
import json
import time
from urllib.parse import urlencode

from lab.common import utc_now


class RequestBudget:
    """One aggregate budget shared by both flood connections in an episode."""

    def __init__(self, deadline, rate=4, maximum=40):
        self.deadline, self.rate, self.maximum = deadline, rate, maximum
        self.used = 0
        self.next_start = time.monotonic()
        self.lock = asyncio.Lock()

    async def take(self):
        async with self.lock:
            when = max(time.monotonic(), self.next_start)
            if self.used >= self.maximum or when >= self.deadline:
                return False
            await asyncio.sleep(max(0, when - time.monotonic()))
            if time.monotonic() >= self.deadline:
                return False
            self.used += 1
            self.next_start = time.monotonic() + 1 / self.rate
            return True


async def http_workload(
    target, source, user, password, scenario, rng, deadline, budget=None, port=8000, varied=False
):
    record = {
        "start": utc_now(),
        "src_ip": source,
        "dst_ip": target,
        "dst_port": port,
        "protocol": 6,
        "success": False,
        "requests": 0,
    }
    writer = None
    latencies = []
    try:
        async with asyncio.timeout(max(0.01, deadline - time.monotonic()) + 2):
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port, local_addr=(source, 0), limit=16384), 2
            )
            record["src_port"] = writer.get_extra_info("sockname")[1]
            if scenario in ("slow_headers", "slow_body"):
                if scenario == "slow_headers":
                    writer.write(f"GET / HTTP/1.1\r\nHost: {target}\r\n".encode())
                else:
                    writer.write(
                        f"POST /slow-body HTTP/1.1\r\nHost: {target}\r\nContent-Length: 8192\r\n\r\n".encode()
                    )
                stop = min(deadline, time.monotonic() + 8)
                count = 0
                while time.monotonic() < stop:
                    writer.write(
                        f"X-Partial-{count}: lab\r\n".encode()
                        if scenario == "slow_headers"
                        else b"x"
                    )
                    await asyncio.wait_for(writer.drain(), 1)
                    count += 1
                    await asyncio.sleep(min(0.5, max(0, stop - time.monotonic())))
                record.update(success=True, outcome="incomplete_request_emitted", writes=count)
            else:
                keep = scenario in ("goldeneye", "benign_keepalive")
                maximum = 40 if scenario == "goldeneye" else (3 if keep else 1)
                if varied and keep:
                    maximum = rng.randint(3, 8) if scenario == "goldeneye" else rng.randint(1, 5)
                for _ in range(maximum):
                    if time.monotonic() >= deadline or (
                        budget is not None and not await budget.take()
                    ):
                        break
                    path, method, body = "/", "GET", b""
                    headers = {"Host": target, "Connection": "keep-alive" if keep else "close"}
                    if scenario in ("web_guess", "benign_login"):
                        path, method = "/login", "POST"
                        body = json.dumps(
                            {
                                "username": user,
                                "password": "incorrect-lab-password"
                                if scenario == "web_guess"
                                else password,
                            }
                        ).encode()
                    elif scenario == "xss_probe":
                        path = "/reflect?" + urlencode(
                            {"q": "<script>window.__kappanet_probe=1</script>"}
                        )
                    elif scenario in ("hulk", "goldeneye"):
                        path = "/?" + urlencode({"nonce": rng.getrandbits(64)})
                        headers.update(
                            {
                                "User-Agent": f"Lab/{rng.getrandbits(32)}",
                                "Cache-Control": "no-cache",
                                "Pragma": "no-cache",
                            }
                        )
                    headers["Content-Length"] = str(len(body))
                    began = time.monotonic()
                    writer.write(
                        (
                            f"{method} {path} HTTP/1.1\r\n"
                            + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                            + "\r\n"
                        ).encode()
                        + body
                    )
                    await asyncio.wait_for(writer.drain(), 2)
                    raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
                    lines = raw.decode("iso-8859-1").split("\r\n")
                    status = int(lines[0].split()[1])
                    fields = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
                    size = int(fields["Content-Length"])
                    if not 0 <= size <= 131072:
                        raise ValueError("Oversized response")
                    response = await asyncio.wait_for(reader.readexactly(size), 2)
                    expected = status == (401 if scenario == "web_guess" else 200)
                    if scenario == "xss_probe":
                        expected &= b"window.__kappanet_probe=1" in response
                    if not expected:
                        raise ValueError("Unexpected receiver response")
                    record["requests"] += 1
                    latencies.append(time.monotonic() - began)
                    if not keep:
                        break
                record.update(success=record["requests"] > 0, outcome="expected_response")
    except (OSError, ValueError, EOFError, asyncio.TimeoutError, asyncio.LimitOverrunError) as exc:
        record.update(success=False, outcome=type(exc).__name__)
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        record["end"] = utc_now()
        if latencies:
            record["max_response_seconds"] = max(latencies)
            record["mean_response_seconds"] = sum(latencies) / len(latencies)
    return record
