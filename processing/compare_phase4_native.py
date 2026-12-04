"""Run the partner's native CICFlowMeter and compare with a saved Mac replay."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import numpy as np
import pandas as pd
from scipy.optimize import linear_sum_assignment

KEY = ["session", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp"]
TASKS = ("binary", "multiclass")
TCP_FILTER = "ip and tcp and host 192.168.64.6 and host 192.168.64.8 and port 8000"
RTOL, ATOL = 1e-12, 1e-12


def sha(data):
    return hashlib.sha256(data).hexdigest()


def score(partner, normalized, output, prefix, frame):
    for task in TASKS:
        model = partner / f"models/cicids_closedset_{task}/model.joblib"
        decisions = output / f"{prefix}_{task}.csv"
        subprocess.run([sys.executable, str(partner / "ml/cicids.py"), "predict",
                        "--input", str(normalized), "--model", str(model),
                        "--output", str(decisions)], check=True)
        labels = pd.read_csv(decisions)["prediction"]
        if len(labels) != len(frame):
            raise ValueError(f"{prefix} {task} prediction count differs from flow count")
        frame[task] = labels


def pairs_by_key(mac, native, features):
    """Match exact-in-tolerance rows first within each key, without relying on CSV order."""
    groups_mac = mac.groupby(KEY, sort=False).indices
    groups_native = native.groupby(KEY, sort=False).indices
    mac_values = mac[features].to_numpy()
    native_values = native[features].to_numpy()
    pairs = []
    for key, mac_idx in groups_mac.items():
        native_idx = groups_native.get(key)
        if native_idx is None:
            continue
        left, right = mac_values[mac_idx], native_values[native_idx]
        differences = (~np.isclose(left[:, None, :], right[None, :, :],
                                   rtol=RTOL, atol=ATOL, equal_nan=True)).sum(axis=2)
        # Prioritize maximizing fully matching rows, then minimizing feature mismatches.
        weight = differences.shape[0] * len(features) + 1
        i, j = linear_sum_assignment(differences + weight * (differences > 0))
        pairs.extend(zip(mac_idx[i], native_idx[j]))
    return pairs


def compare(mac, native, features, output):
    pairs = pairs_by_key(mac, native, features)
    mac_only = mac.drop(index=[i for i, _ in pairs])
    native_only = native.drop(index=[j for _, j in pairs])
    for name, frame in [("mac", mac_only), ("native", native_only)]:
        frame.to_csv(output / f"{name}_unmatched.csv", index=False)

    comparisons, mismatches = [], []
    samples = {"overall": (mac, native, pairs)}
    for session in sorted(set(mac.session) | set(native.session)):
        samples[session] = (mac[mac.session == session], native[native.session == session],
                            [(i, j) for i, j in pairs if mac.at[i, "session"] == session])
    for session, (mac_frame, native_frame, matches) in samples.items():
        left = mac.loc[[i for i, _ in matches]]
        right = native.loc[[j for _, j in matches]]
        x, y = left[features].to_numpy(), right[features].to_numpy()
        close = np.isclose(x, y, rtol=RTOL, atol=ATOL, equal_nan=True)
        equal = (x == y) | (np.isnan(x) & np.isnan(y))
        mac_diff = (~close).any(axis=1)
        pair_summary = {
            "session": session, "mac_flow_rows": len(mac_frame), "native_flow_rows": len(native_frame),
            "paired_rows": len(matches), "mac_unmatched": len(mac_frame) - len(matches),
            "native_unmatched": len(native_frame) - len(matches),
            "rows_exactly_equal": int(equal.all(axis=1).sum()),
            "rows_with_all_76_matching": int(close.all(axis=1).sum()),
        }
        for task in TASKS:
            ml, nl = left[task].to_numpy(), right[task].to_numpy()
            pair_summary[f"{task}_prediction_disagreements"] = int((ml != nl).sum())
            pair_summary[f"{task}_native_alerts"] = int((native_frame[task] != "BENIGN").sum())
            pair_summary[f"{task}_mac_alerts"] = int((mac_frame[task] != "BENIGN").sum())
            mac_diff |= ml != nl
        if session == "overall":
            finite = np.isfinite(x) & np.isfinite(y)
            differences = np.zeros_like(x)
            np.subtract(x, y, out=differences, where=finite)
            absolute = np.where(finite, np.abs(differences), -np.inf)
            maxima = absolute.max(axis=0, initial=-np.inf)
            pd.DataFrame({"feature": features, "paired_values": len(matches),
                          "matching_values": close.sum(axis=0), "exact_values": equal.sum(axis=0),
                          "max_finite_absolute_difference": np.where(np.isfinite(maxima), maxima, np.nan)}
                         ).to_csv(output / "feature_comparison.csv", index=False)
            for offset in np.flatnonzero(mac_diff):
                record = left.iloc[offset][KEY].to_dict()
                record.update(mac_row=int(left.index[offset]), native_row=int(right.index[offset]),
                              different_features=";".join(np.asarray(features)[~close[offset]]))
                for task in TASKS:
                    record[f"mac_{task}"] = left.iloc[offset][task]
                    record[f"native_{task}"] = right.iloc[offset][task]
                mismatches.append(record)
        comparisons.append(pair_summary)
    detail_columns = KEY + ["mac_row", "native_row", "different_features"] + [
        f"{side}_{task}" for task in TASKS for side in ("mac", "native")
    ]
    pd.DataFrame(mismatches, columns=detail_columns).to_csv(output / "paired_differences.csv", index=False)
    table = pd.DataFrame(comparisons)
    table.to_csv(output / "summary.csv", index=False)
    return table


def extract_native(capture, reference, output, extract_one, read_features):
    raw_pcaps = output / "tcp_pcaps"
    raw_pcaps.mkdir()
    native_output = output / "native"
    native_records = []
    capture_bytes = capture.read_bytes()
    if sha(capture_bytes) != reference["capture_sha256"]:
        raise ValueError("The Phase 4 ZIP does not match the capture used in the Mac replay")
    with ZipFile(capture) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        if manifest["stage"] != "challenge" or manifest["sessions"] != reference["sessions"]:
            raise ValueError("Unexpected capture stage or session list")
        for session in manifest["sessions"]:
            full_pcap = raw_pcaps / f"{session}.full.pcap"
            pcap = raw_pcaps / f"{session}.pcap"
            original = archive.read(pcap.name)
            if sha(original) != manifest["files_sha256"][pcap.name]:
                raise ValueError(f"PCAP hash differs from Phase 4 manifest for {session}")
            full_pcap.write_bytes(original)
            subprocess.run(["tcpdump", "-r", str(full_pcap), "-w", str(pcap), TCP_FILTER], check=True)
            full_pcap.unlink()
            extract_one(pcap, native_output)
            sidecar = json.loads((native_output / f"{session}.extraction.json").read_text())
            raw = native_output / "raw" / f"{pcap.name}_Flow.csv"
            frame = read_features(raw)
            captured_packets = reference["tcp_packets_by_session"][session]
            if sidecar["pcap"]["packet_count"] != captured_packets:
                raise ValueError(f"Native input packet count differs from the Mac replay for {session}")
            exported_packets = int((frame.total_fwd_packets + frame.total_backward_packets).sum())
            print(f"{session}: {len(frame)} native flow rows, {exported_packets}/{captured_packets} TCP packets represented")
            frame.insert(0, "session", session)
            native_records.append(frame)
    return pd.concat(native_records, ignore_index=True)


def run(args):
    sys.path.insert(0, str(args.partner))
    from lab.extraction import EXTRACTOR_VERSION, extract_one, read_features
    from lab.schema import CIC_FEATURES

    metadata = json.loads((args.mac / "metadata.json").read_text())
    features = list(CIC_FEATURES)
    if EXTRACTOR_VERSION != metadata["extractor_core_commit"]:
        raise ValueError("Native and Mac extractor source revisions differ")
    for task in TASKS:
        model = args.partner / f"models/cicids_closedset_{task}/model.joblib"
        if sha(model.read_bytes()) != metadata["model_sha256"][task]:
            raise ValueError(f"Frozen {task} model bytes differ from the Mac replay")
        training = json.loads(model.with_name("training.json").read_text())
        if training["features"] != features or len(set(features)) != 76:
            raise ValueError("CIC adapter disagrees with the model's ordered feature list")

    mac_csv = args.mac / "normalized_flows.csv"
    mac = pd.read_csv(mac_csv, float_precision="round_trip")
    saved = pd.read_csv(args.mac / "phase4_predictions.csv")
    identifiers = [field for field in KEY if field != "session"]
    pd.testing.assert_frame_equal(mac[identifiers], saved[identifiers])
    mac.insert(0, "session", saved.session)
    args.output.mkdir(parents=True, exist_ok=False)
    score(args.partner, mac_csv, args.output, "mac_rescored", mac)
    pd.testing.assert_frame_equal(mac[list(TASKS)], saved[list(TASKS)])
    native = extract_native(args.capture, metadata, args.output, extract_one, read_features)
    native_csv = args.output / "native_normalized.csv"
    native.drop(columns="session").to_csv(native_csv, index=False)
    score(args.partner, native_csv, args.output, "native", native)
    native.to_csv(args.output / "native_with_predictions.csv", index=False)
    summary = compare(mac, native, features, args.output)
    provenance = {"phase4_capture_sha256": metadata["capture_sha256"],
                  "partner_commit": metadata["partner_commit"], "extractor_core_commit": EXTRACTOR_VERSION,
                  "model_sha256": metadata["model_sha256"],
                  "mac_features_sha256": sha(mac_csv.read_bytes()),
                  "mac_predictions_sha256": sha((args.mac / "phase4_predictions.csv").read_bytes()),
                  "float_rtol": RTOL, "float_atol": ATOL, "tcp_filter": TCP_FILTER,
                  "mac_predictions_reproduced": True}
    (args.output / "comparison_metadata.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(summary.to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--partner", type=lambda raw: Path(raw).resolve(),
                        default=Path(__file__).resolve().parents[1])
    for argument in ("mac", "capture", "output"):
        parser.add_argument("--" + argument, required=True, type=lambda raw: Path(raw).resolve())
    run(parser.parse_args())
