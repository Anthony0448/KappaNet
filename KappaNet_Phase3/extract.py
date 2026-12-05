"""Classic Ethernet PCAP extraction using receiver-timed marker windows."""
import struct
import socket
import numpy as np
from sender import PROFILES

def extract(stream, session):
    markers, syns = [], []
    end = None
    header = stream.read(24)
    formats = {bytes.fromhex(m): (order, scale) for m, order, scale in [
        ("d4c3b2a1", "<", 1e6), ("a1b2c3d4", ">", 1e6),
        ("4d3cb2a1", "<", 1e9), ("a1b23c4d", ">", 1e9)]}
    order, scale = formats[header[:4]]
    if struct.unpack_from(order+"I", header, 20)[0] != 1:
        raise ValueError("Capture on the private Ethernet interface (classic Ethernet PCAP required)")
    while record := stream.read(16):
        sec, frac, size, original = struct.unpack(order+"4I", record)
        frame = stream.read(size)
        if len(frame) != size or size != original:
            raise ValueError("Truncated packet")
        if frame[12:14] != bytes.fromhex("0800"):
            continue
        ip = frame[14:]
        if ip[12:20] != socket.inet_aton("192.168.64.6")+socket.inet_aton("192.168.64.8"):
            continue
        segment = ip[(ip[0] & 15)*4:int.from_bytes(ip[2:4], "big")]
        port = int.from_bytes(segment[2:4], "big")
        t = sec + frac/scale
        if ip[9] == 6 and port == 8000 and segment[13] & 18 == 2:
            syns.append(t)
        if ip[9] == 17 and port == 18001:
            msg = segment[8:].decode()
            if msg == "K2,end":
                end = t
            else:
                prefix, index, profile, expected = msg.split(",")
                if prefix != "K2" or int(index) != len(markers) or profile not in PROFILES:
                    raise ValueError(f"Invalid marker in {session}")
                markers.append((t, profile, int(expected)))
    if not markers or end is None:
        raise ValueError(f"Incomplete session {session}")
    syns = np.array(syns)
    for i, (start, profile, expected) in enumerate(markers):
        following = markers[i + 1][0] if i + 1 < len(markers) else end
        if following - start < 10:
            raise ValueError(f"Overlapping windows in {session}")
        delta = syns[(syns >= start) & (syns < start + 10)] - start
        delta.sort()
        gaps = np.diff(delta)
        rolling_peak = max((np.searchsorted(delta, t + 1, side="left") - i for i, t in enumerate(delta)), default=0)
        bins = np.bincount(delta.astype(int), minlength=10)
        total, peak = len(delta), int(max(bins))
        if total != expected:
            raise ValueError(f"{session} window {i}: expected {expected} SYNs, saw {total}; inspect PCAP for loss or retransmissions")
        yield dict(session=session, split=session.split("_")[0], window=i,
                   profile=profile, label=int(profile == "repeated_cluster"),
                   total=total, peak=peak, peak_share=peak / total if total else 0,
                   active_seconds=np.count_nonzero(bins), std_per_second=bins.std(),
                   mean_gap=float(gaps.mean()) if len(gaps) else 0,
                   std_gap=float(gaps.std()) if len(gaps) else 0,
                   longest_gap=float(gaps.max()) if len(gaps) else 0,
                   rolling_peak=int(rolling_peak),
                   rolling_share=rolling_peak / total if total else 0)

