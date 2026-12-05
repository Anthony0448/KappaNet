"""Ubuntu/BCC collector: packet telemetry only; no filtering/blocking of host traffic."""
import argparse
import csv
import ipaddress
import json
import math
import socket
import signal
import time
from lab import SENDER, RECEIVER, PORT, SESSIONS, session_paths
from core import Windows, COLUMNS, VERSION, WINDOW

BPF_SOURCE = r'''
#include <uapi/linux/bpf.h>
#include <bcc/proto.h>
struct event_t { u64 ns; u32 src; u32 dst; u16 port; };
BPF_PERF_OUTPUT(events);
int observe(struct __sk_buff *skb) {
    if (skb->len < 54 || load_half(skb, 12) != 0x0800) return 0;
    u32 vihl = load_byte(skb, 14);
    u32 ihl = (vihl & 15) * 4;
    u32 total = load_half(skb, 16);
    if ((vihl >> 4) != 4 || ihl < 20 || load_byte(skb, 23) != 6) return 0;
    if (load_half(skb, 20) & 0x3fff) return 0;
    if (total < ihl + 20 || skb->len < 14 + total) return 0;
    u32 dst = load_word(skb, 30);
    if (dst != TARGET_IP || load_word(skb, 26) != SOURCE_IP) return 0;
    u32 tcp = 14 + ihl;
    u32 thl = (load_byte(skb, tcp + 12) >> 4) * 4;
    if (thl < 20 || total < ihl + thl) return 0;
    if ((load_byte(skb, tcp + 13) & 0x12) != 0x02) return 0;
    if (load_half(skb, tcp + 2) != SERVICE_PORT) return 0;
    struct event_t e = {};
    e.ns = bpf_ktime_get_ns();
    e.src = load_word(skb, 26);
    e.dst = dst;
    e.port = load_half(skb, tcp + 2);
    events.perf_submit(skb, &e, sizeof(e));
    return 0;
}
'''


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--iface', required=True)
    p.add_argument('session', choices=SESSIONS)
    p.add_argument('--root', default='recordings')
    a = p.parse_args()
    if a.iface in ('any', 'lo') or a.iface not in {name for _, name in socket.if_nameindex()}:
        p.error('Choose the Ubuntu Ethernet interface facing Kali (ip route get 192.168.64.6)')
    from bcc import BPF
    out, status, _ = session_paths(a.root, a.session)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() or status.exists():
        p.error(f"{out.parent} already has a recording. Choose a new --root for a retake.")
    stats = dict(schema=VERSION, session_id=a.session, target=RECEIVER, source=SENDER, service_port=PORT, interface=a.iface,
                 lost_events=0, syn_packets=0, windows=0, valid=False)
    offset = time.time()-time.monotonic()
    b = BPF(text=BPF_SOURCE.replace('TARGET_IP', str(int(ipaddress.IPv4Address(RECEIVER)))+'U')
            .replace('SOURCE_IP', str(int(ipaddress.IPv4Address(SENDER)))+'U')
            .replace('SERVICE_PORT', str(PORT)))
    fn = b.load_func('observe', BPF.SOCKET_FILTER)
    BPF.attach_raw_socket(fn, a.iface)
    def interrupt(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    error = None
    with out.open('x', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        f.flush()
        def emit(row):
            if row['window_start'] >= first_full_window:
                writer.writerow(row)
                f.flush()
                stats['windows'] += 1
        windows = Windows(a.session, emit)
        def event(cpu, data, size):
            nonlocal error
            if error:
                return
            try:
                e = b['events'].event(data)
                windows.add(e.ns/1e9+offset, str(ipaddress.IPv4Address(e.src)),
                            str(ipaddress.IPv4Address(e.dst)), e.port)
                stats['syn_packets'] += 1
            except Exception as ex:
                error = ex
        def lost(*args):
            stats['lost_events'] += int(args[-1])
        try:
            b['events'].open_perf_buffer(event, lost_cb=lost, page_cnt=256)
            first_full_window = math.ceil(time.time()/WINDOW)*WINDOW
            print('Collecting. Start traffic after the next 10-second boundary; Ctrl+C stops.', flush=True)
            while True:
                b.perf_buffer_poll(timeout=200)
                if error:
                    raise error
                if stats['lost_events']:
                    raise RuntimeError('Lost telemetry; this run is invalid. Reduce traffic rate.')
                if abs((time.time()-time.monotonic())-offset) > 0.05:
                    raise RuntimeError('Wall clock jumped; restart collector after clock stabilizes')
                windows.advance(time.time())
        except KeyboardInterrupt:
            stats['valid'] = stats['windows'] > 0 and not stats['lost_events'] and error is None
        except Exception as ex:
            stats['error'] = str(ex)
            raise
        finally:
            # Do not emit the unfinished trailing window; first partial window also excluded.
            stats['discarded_active_windows'] = len(windows.rows)
            stats['clock_offset_seconds'] = offset
            status.write_text(json.dumps(stats, indent=2))
            b.cleanup()
            print(json.dumps(stats, indent=2))

if __name__ == '__main__':
    main()
