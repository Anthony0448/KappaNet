"""Small synthetic fixtures only; these are not collected research traffic."""

import os
from datetime import datetime, timezone

import pandas as pd
import pytest

# Use bundled fonts for deterministic plots and avoid slow macOS system font discovery.
os.environ.setdefault("MPL_IGNORE_SYSTEM_FONTS", "1")

from lab.common import ROOT, digest, load_config, save_json


@pytest.fixture
def cfg():
    return load_config(ROOT / "config.yaml")


@pytest.fixture
def manifest():
    return {
        "experiment_id": "fixture_run",
        "generator_ip": "192.168.56.10",
        "victim_ip": "192.168.56.20",
        "scenario": "benign",
        "status": "completed",
        "configuration": {"experiment": {"clock_tolerance_seconds": 0.25}},
        "traffic": {
            "experiment_id": "fixture_run",
            "scenario": "benign",
            "generator_ip": "192.168.56.10",
            "victim_ip": "192.168.56.20",
            "status": "completed",
            "label": "BENIGN",
            "start": "2026-01-01T00:00:00+00:00",
            "end": "2026-01-01T00:00:10+00:00",
            "operations": [
                {
                    "src_ip": "192.168.56.10",
                    "dst_ip": "192.168.56.20",
                    "src_port": 41000,
                    "dst_port": 8000,
                    "protocol": 6,
                    "start": "2026-01-01T00:00:02.1+00:00",
                    "end": "2026-01-01T00:00:02.9+00:00",
                    "success": True,
                }
            ],
        },
    }


@pytest.fixture
def flow():
    return {
        "src_ip": "192.168.56.10",
        "dst_ip": "192.168.56.20",
        "src_port": 41000,
        "dst_port": 8000,
        "protocol": 6,
        "timestamp": "2026-01-01 00:00:02",
        "flow_duration": 0.8,
        "tot_fwd_pkts": 3,
    }


@pytest.fixture
def synthetic_pcap(tmp_path):
    from scapy.all import IP, TCP, Ether, Raw, wrpcap

    packets = []
    specs = [
        ("192.168.56.10", "192.168.56.20", 41000, 8000, "S", b""),
        ("192.168.56.20", "192.168.56.10", 8000, 41000, "SA", b""),
        ("192.168.56.10", "192.168.56.20", 41000, 8000, "PA", b"GET / HTTP/1.0\r\n\r\n"),
        ("192.168.56.20", "192.168.56.10", 8000, 41000, "PA", b"HTTP/1.0 200 OK\r\n\r\nOK"),
        ("192.168.56.10", "192.168.56.20", 41000, 8000, "FA", b""),
        ("192.168.56.20", "192.168.56.10", 8000, 41000, "FA", b""),
    ]
    base = datetime(2026, 1, 1, 0, 0, 2, tzinfo=timezone.utc).timestamp()
    for index, (src, dst, sport, dport, flags, payload) in enumerate(specs):
        packet = (
            Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, flags=flags)
        )
        if payload:
            packet = packet / Raw(load=payload)
        packet.time = base + index * 0.2
        packets.append(packet)
    path = tmp_path / "synthetic_fixture.pcap"
    wrpcap(str(path), packets)
    return path


@pytest.fixture
def toy_dataset(tmp_path):
    # Deliberately artificial classifier fixture: never exported as experimental results.
    rows = []
    for scenario, label, base in [
        ("benign", "BENIGN", 10),
        ("port_scan", "PortScan", 40),
        ("http_burst", "HTTP_BURST", 100),
    ]:
        for run in range(4):
            for flow in range(5):
                rows.append(
                    {
                        "flow_duration": (base + flow) / 10,
                        "tot_fwd_pkts": base + flow,
                        "experiment_id": f"fixture_{scenario}_{run}",
                        "scenario": scenario,
                        "label": label,
                    }
                )
    path = tmp_path / "fixture.csv"
    pd.DataFrame(rows).to_csv(path, index=False)
    save_json(
        path.with_suffix(".schema.json"),
        {"features": ["flow_duration", "tot_fwd_pkts"], "dataset_sha256": digest(path)},
    )
    return path
