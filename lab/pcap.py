"""Validate standard PCAP with tcpdump, never a custom capture implementation."""

from __future__ import annotations

import struct
from pathlib import Path

from lab.common import command, digest


def validate_pcap(path: Path) -> dict:
    with path.open("rb") as source:
        header = source.read(24)
    magics = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
    if len(header) != 24 or header[:4] not in magics:
        raise ValueError(f"Not a standard PCAP: {path}")
    endian = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    if struct.unpack(endian + "HH", header[4:8]) != (2, 4):
        raise ValueError("Unsupported PCAP version")
    if path.stat().st_size <= 24:
        raise ValueError(f"Empty PCAP: {path}")
    # tcpdump also checks packet record truncation. Count packets without loading payloads.
    result = command(["tcpdump", "-nn", "-q", "-t", "-r", str(path)], timeout=45)
    count = len(result.stdout.splitlines())
    if count == 0 or "truncated" in result.stderr.lower():
        raise ValueError("PCAP contains no valid packets or is truncated")
    return {"packet_count": count, "bytes": path.stat().st_size, "sha256": digest(path)}
