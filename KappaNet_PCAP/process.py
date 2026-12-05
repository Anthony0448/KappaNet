"""Extract scheduled windows from classic Ethernet PCAPs using receiver timestamps."""
import argparse
import csv
import json
import tempfile
import os
from pathlib import Path
from collections import Counter
from core import COLUMNS, WINDOW, read_pcap, syn_from_ethernet
from lab import PORT, RECEIVER, SENDER, SESSIONS

def extract(root, session):
    folder = Path(root) / session
    schedule = json.loads((folder / 'schedule.json').read_text())
    _, _, _, blocks, length = SESSIONS[session]
    expected = schedule['windows']
    if (schedule['session_id'], schedule['src_ip'], schedule['dst_ip'], schedule['port']) != (session, SENDER, RECEIVER, PORT):
        raise ValueError(f'{session}: schedule does not match this service')
    if len(expected) != blocks * length:
        raise ValueError(f'{session}: incomplete schedule')
    seconds = {}
    previous = None
    for i, w in enumerate(expected):
        start = w['window_start']
        if (start % WINDOW or w['requests'] not in (8, 12, 16, 20)
                or w['block'] != i // length + 1
                or previous is not None and (start <= previous or i % length and start != previous + WINDOW)
                or not start <= w['receiver_first'] <= w['receiver_last'] < start + WINDOW):
            raise ValueError(f'{session}: invalid schedule at {start}')
        seconds[start] = Counter()
        previous = start
    for timestamp, packet in read_pcap(folder/'traffic.pcap'):
        second = int(timestamp)
        start = second - second % WINDOW
        if start in seconds and syn_from_ethernet(packet) == (SENDER, RECEIVER, PORT):
            seconds[start][second] += 1
    rows = []
    excess = 0
    for w in expected:
        start = w['window_start']
        bins = seconds[start]
        count = sum(bins.values())
        if count < w['requests']:
            raise ValueError(f"{session} at {start}: captured {count} SYNs for {w['requests']} requests. Check capture, interface and schedule pairing.")
        excess += count - w['requests']
        rows.append(dict(zip(COLUMNS,[session,start,SENDER,RECEIVER,count,1,max(bins.values())])))
    print(f'{session}: {len(rows)} verified windows, {excess} excess SYNs')
    return rows

def write_csv(path, rows):
    with path.open('x', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

def prepare(root, output):
    output = Path(output)
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)/'data'
        stage.mkdir()
        manifest = []
        seen = set()
        for session,(split,label,*_) in SESSIONS.items():
            if split == 'demo':
                continue
            rows = extract(root,session)
            times = {r['window_start'] for r in rows}
            if seen & times:
                raise ValueError('Independent recordings have overlapping times')
            seen.update(times)
            name = session+'.csv'
            write_csv(stage/name,rows)
            manifest.append(dict(path=name,session_id=session,label=label,split=split,start='',end=''))
        write_csv(stage/'manifest.csv',manifest)
        os.rename(stage,output)

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--root',default='raw')
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check',choices=SESSIONS)
    mode.add_argument('--out')
    p.add_argument('--compare',help='Optional eBPF windows.csv for the checked session')
    a = p.parse_args()
    if a.compare and not a.check:
        p.error('--compare needs --check')
    if a.check:
        rows = extract(a.root,a.check)
        if a.compare:
            status = json.loads(Path(a.compare).with_suffix('.status.json').read_text())
            if not status['valid'] or status['lost_events'] or status['session_id'] != a.check:
                raise ValueError('Invalid eBPF recording')
            with open(a.compare) as f:
                observed = list(csv.DictReader(f))
            starts = {str(r['window_start']) for r in rows}
            actual = [r for r in observed if r['window_start'] in starts]
            if actual != [{k:str(v) for k,v in row.items()} for row in rows]:
                raise ValueError('eBPF rows differ from PCAP in scheduled windows')
            print(f'All {len(rows)} scheduled windows match eBPF.')
    else:
        prepare(a.root,a.out)
