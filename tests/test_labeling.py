import pytest

from lab.common import digest, save_json
from lab.dataset import build_dataset, label_flow, validate_dataset
from lab.extraction import extract_one, read_features


def test_label_matching_flow(flow, manifest):
    assert label_flow(flow, manifest) == ("BENIGN", "matched")
    flow["src_ip"], flow["dst_ip"] = flow["dst_ip"], flow["src_ip"]
    flow["src_port"], flow["dst_port"] = flow["dst_port"], flow["src_port"]
    assert label_flow(flow, manifest)[0] == "BENIGN"


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"dst_port": 22}, "unmatched_endpoints_ports_or_journal"),
        ({"timestamp": "2026-01-01 00:00:00"}, "scenario_boundary_ambiguous"),
        ({"timestamp": "2026-01-01 00:00:07"}, "operation_time_ambiguous"),
    ],
)
def test_ambiguous_flow(flow, manifest, change, reason):
    flow.update(change)
    assert label_flow(flow, manifest) == (None, reason)


def test_failed_run_not_labeled(flow, manifest):
    manifest["status"] = "failed"
    assert label_flow(flow, manifest)[0] is None


def test_reused_tuple_ambiguous(flow, manifest):
    manifest["traffic"]["operations"] *= 2
    assert label_flow(flow, manifest)[1] == "operation_time_ambiguous"


def test_invalid_csv_schema(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text("src_ip, src_ip\na,b\n")
    with pytest.raises(ValueError):
        read_features(path)


@pytest.mark.integration
def test_actual_extractor_and_label_pipeline(synthetic_pcap, tmp_path, manifest):
    output = tmp_path / "features"
    csv = extract_one(synthetic_pcap, output)
    frame = read_features(csv)
    # The fixture spans exactly one second: validates pinned duration units and timestamps.
    assert len(frame) == 1
    # Pin observed upstream quirks rather than silently modifying extracted values.
    assert frame.iloc[0]["src_ip"] == "192.168.56.20"
    assert frame.iloc[0]["src_port"] == 41000
    assert frame.iloc[0]["tot_fwd_pkts"] + frame.iloc[0]["tot_bwd_pkts"] == 7
    assert frame.iloc[0]["flow_duration"] == pytest.approx(1.0)
    assert frame.iloc[0]["timestamp"] == "2026-01-01 00:00:02"
    manifest["traffic"]["operations"][0]["end"] = "2026-01-01T00:00:03.1+00:00"
    manifest["capture_file"] = synthetic_pcap.name
    manifest["pcap_validation"] = {"sha256": digest(synthetic_pcap)}
    manifests = tmp_path / "manifests"
    save_json(manifests / "fixture.json", manifest)
    dataset = tmp_path / "combined.csv"
    stats = build_dataset(manifests, output, dataset)
    assert stats["flows"] == 1 and stats["labels"] == {"BENIGN": 1}
    combined, features = validate_dataset(dataset, dataset.with_suffix(".schema.json"))
    assert "src_port" not in combined.columns
    assert "timestamp" not in features
    # Input hashes protect labeling from changed CSV values.
    csv.write_text(csv.read_text().replace("192.168.56.10", "192.168.56.99"))
    with pytest.raises(ValueError, match="hash mismatch"):
        build_dataset(manifests, output, dataset)
