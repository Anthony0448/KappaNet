"""Explicit synthetic fixtures; no VM access or live SYN sending."""

import json

import joblib
import pandas as pd
import pytest
from scapy.all import IP, TCP

from lab.common import digest, save_json
from lab.learning import evaluate, train, window_split
from lab.windows import build, temporal


def test_temporal_handshake():
    packets = []
    for i, (src, dst, sport, dport, flags) in enumerate(
        [
            ("192.168.56.10", "192.168.56.20", 41000, 8000, "S"),
            ("192.168.56.20", "192.168.56.10", 8000, 41000, "SA"),
            ("192.168.56.10", "192.168.56.20", 41000, 8000, "A"),
        ]
    ):
        p = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
        p.time = i * 0.1
        packets.append(p)
    values = temporal(packets, "192.168.56.10", 0)
    assert values["syn_total"] == 1
    assert values["completion_ratio"] == 1
    assert values["iat_mean"] == pytest.approx(0.1)
    assert values["peak_average_ratio"] == 10
    assert temporal([], "192.168.56.10", 0)["completion_ratio"] == 0


def test_manual_window_extraction(synthetic_pcap, tmp_path, cfg, manifest):
    traffic = manifest["traffic"]
    traffic.update(
        experiment_id="fixture",
        scenario="benign",
        random_seed=10,
        clock=dict(offset=0, uncertainty=0.01, verified=True),
        profile="mixed",
    )
    traffic["start"] = "2026-01-01T00:00:00+00:00"
    traffic["end"] = "2026-01-01T00:00:30+00:00"
    traffic["operations"][0]["start"] = "2026-01-01T00:00:02+00:00"
    traffic["operations"][0]["end"] = "2026-01-01T00:00:03.1+00:00"
    folder = tmp_path / "manifests"
    save_json(folder / "fixture.traffic.json", traffic)
    save_json(
        folder / "benign_fixture.capture.json",
        dict(
            experiment_id="fixture",
            scenario="benign",
            status="completed",
            capture_file=synthetic_pcap.name,
            start="2025-12-31T23:59:59+00:00",
            end="2026-01-01T00:00:31+00:00",
            validation=dict(sha256=digest(synthetic_pcap)),
            packet_statistics=dict(dropped=0),
        ),
    )
    records = build(folder, tmp_path, tmp_path / "out", cfg, tmp_path / "cache")
    assert len(records["combined"]) == 1
    for name in records:
        assert records[name][0]["observation_id"] == "fixture_0000"
    assert records["temporal"][0]["temporal_syn_total"] == 1
    assert (tmp_path / "out/combined.schema.json").exists()
    from lab.windows import assemble

    metadata_path = folder / "benign_fixture.capture.json"
    cap = json.loads(metadata_path.read_text())
    cap["packet_statistics"]["dropped"] = 1
    save_json(metadata_path, cap)
    with pytest.raises(ValueError, match="dropped"):
        assemble(folder, tmp_path, cfg)


def test_window_split_and_model(tmp_path):
    rows = []
    for i, (scenario, label) in enumerate(
        [("benign", "BENIGN"), ("port_scan", "PortScan"), ("syn_burst", "SYN_BURST")]
    ):
        for run in range(6):
            rows.append(
                dict(
                    experiment_id=f"{scenario}_{run}",
                    scenario=scenario,
                    label=label,
                    seed=i * 100 + run,
                    profile="mixed",
                    observation_id=f"{scenario}_{run}_0",
                    temporal_syn_total=10 + i,
                )
            )
    frame = pd.DataFrame(rows)
    training, validation, test = window_split(frame, 42)
    assert (len(training), len(validation), len(test)) == (9, 3, 6)
    assert not set(training) & set(test) and not set(validation) & set(test)
    path = tmp_path / "fixture.csv"
    frame.to_csv(path, index=False)
    save_json(
        path.with_suffix(".schema.json"),
        dict(features=["temporal_syn_total"], dataset_sha256=digest(path)),
    )
    model = tmp_path / "fixture.joblib"
    train(path, model, "multiclass", 42, dict(n_estimators=5))
    assert joblib.load(model)["pipeline"]["classifier"].n_estimators == 5
    assert evaluate(path, model, tmp_path / "report")["counts"]["test"] == 6
    assert evaluate(path, model, tmp_path / "validation", "validation")["test_flows"] == 3
    with pytest.raises(ValueError, match="six"):
        window_split(frame[~frame.experiment_id.str.endswith("_5")], 42)
    frame.loc[1, "seed"] = frame.loc[0, "seed"]
    with pytest.raises(ValueError, match="unique"):
        window_split(frame, 42)


def test_syn_limits(cfg, tmp_path):
    from lab.traffic import run_scenario

    with pytest.raises(ValueError, match="SYN budget"):
        run_scenario(cfg, "syn_burst", "fixture", tmp_path / "journal.json", dict(max_requests=201))


def test_syn_packet_construction_without_sending(monkeypatch):
    import scapy.all as scapy

    from lab.traffic import syn_operation

    calls = []

    def fake(packet, **kwargs):
        calls.append((packet, kwargs))
        return None

    monkeypatch.setattr(scapy, "sr1", fake)
    result = syn_operation("192.168.56.20", 8000, "192.168.56.10", 21000, 123)
    packet, options = calls[0]
    assert packet[IP].src == "192.168.56.10"
    assert int(packet[TCP].flags) == 2
    assert options["retry"] == 0 and options["timeout"] == 0.5
    assert result["success"]
