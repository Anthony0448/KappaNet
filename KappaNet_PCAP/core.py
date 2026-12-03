"""Shared packet definition and bounded, event-time window aggregation."""
import collections
import ipaddress
import math
import struct

VERSION = 'tcp-syn-window-v1'
WINDOW = 10
FEATURES = ['syn_packets', 'unique_dst_ports', 'peak_syn_per_second']
META = ['session_id', 'window_start', 'src_ip', 'dst_ip']
COLUMNS = META + FEATURES


def syn_from_ethernet(frame):
    # Scope: untagged Ethernet, unfragmented IPv4 TCP SYN=1 ACK=0.
    if len(frame) < 54 or frame[12:14] != b'\x08\x00':
        return None
    p = 14
    ihl = (frame[p] & 15) * 4
    total = struct.unpack_from('!H', frame, p + 2)[0]
    if (frame[p] >> 4 != 4 or ihl < 20 or frame[p+9] != 6
            or struct.unpack_from('!H', frame, p+6)[0] & 0x3fff
            or total < ihl + 20 or len(frame) < p + total):
        return None
    tcp = p + ihl
    thl = (frame[tcp+12] >> 4) * 4
    if thl < 20 or total < ihl + thl or frame[tcp+13] & 0x12 != 0x02:
        return None
    return (str(ipaddress.IPv4Address(frame[p+12:p+16])),
            str(ipaddress.IPv4Address(frame[p+16:p+20])),
            struct.unpack_from('!H', frame, tcp+2)[0])


def read_pcap(path):
    """Stream classic Ethernet PCAP. Reject unsupported formats rather than guess."""
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
               b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    with open(path, 'rb') as f:
        header = f.read(24)
        if len(header) != 24 or header[:4] not in formats:
            raise ValueError('Expected classic PCAP; convert PCAPNG with editcap -F pcap input output')
        endian, scale = formats[header[:4]]
        if struct.unpack(endian+'HHIIII', header[4:])[-1] != 1:
            raise ValueError('Only Ethernet PCAP linktype 1 is supported; do not capture on any/lo')
        while True:
            h = f.read(16)
            if not h:
                break
            if len(h) != 16:
                raise ValueError('Truncated PCAP record header')
            sec, fraction, size, original = struct.unpack(endian+'IIII', h)
            if size > 16 * 1024 * 1024 or fraction >= scale:
                raise ValueError('Malformed PCAP record')
            packet = f.read(size)
            if len(packet) != size or size < original:
                raise ValueError('Truncated packet; capture full packets with tcpdump -s 0')
            yield sec + fraction / scale, packet


class Windows:
    def __init__(self, session_id, emit, max_keys=100000, grace=2):
        if not session_id:
            raise ValueError('A unique session ID is required')
        self.session = session_id
        self.emit = emit
        self.max_keys = max_keys
        self.grace = grace
        self.rows = {}
        self.highwater = -math.inf
        self.closed_before = -math.inf

    def advance(self, timestamp):
        self.highwater = max(self.highwater, timestamp)
        cutoff = math.floor((self.highwater-self.grace) / WINDOW) * WINDOW
        for key in sorted(k for k in self.rows if k[0] < cutoff):
            self._emit(key)
        self.closed_before = max(self.closed_before, cutoff)

    def add(self, timestamp, src, dst, port):
        start = math.floor(timestamp / WINDOW) * WINDOW
        if start < self.closed_before:
            raise ValueError('Event arrived after its window closed; increase grace or inspect timestamps')
        self.advance(timestamp)
        key = (start, src, dst)
        if key not in self.rows:
            if len(self.rows) >= self.max_keys:
                raise RuntimeError('Active-window limit reached; run invalid, increase capacity')
            self.rows[key] = [0, set(), collections.Counter()]
        row = self.rows[key]
        row[0] += 1
        row[1].add(int(port))
        row[2][math.floor(timestamp)] += 1

    def _emit(self, key):
        count, ports, seconds = self.rows.pop(key)
        self.emit(dict(zip(COLUMNS, [self.session, *key, count, len(ports), max(seconds.values())])))

    def finish(self):
        for key in sorted(list(self.rows)):
            self._emit(key)
