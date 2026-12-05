"""Adapt the pinned Java CICFlowMeter CSV and score the frozen CIC bundles."""

import argparse
import csv
import hashlib
import json
import re
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

MODEL_ROOT = Path(__file__).resolve().parent / "models"
# Java v4 header spellings that differ from the normalized CICIDS2017 names.
ALIASES = {
    "total_fwd_packet": "total_fwd_packets",
    "total_bwd_packets": "total_backward_packets",
    "total_length_of_fwd_packet": "total_length_of_fwd_packets",
    "total_length_of_bwd_packet": "total_length_of_bwd_packets",
    "packet_length_min": "min_packet_length",
    "packet_length_max": "max_packet_length",
    "cwr_flag_count": "cwe_flag_count",  # Legacy CICIDS2017 header spelling.
    "fwd_segment_size_avg": "avg_fwd_segment_size",
    "bwd_segment_size_avg": "avg_bwd_segment_size",
    "fwd_bytes_bulk_avg": "fwd_avg_bytes_bulk",
    "fwd_packet_bulk_avg": "fwd_avg_packets_bulk",
    "fwd_bulk_rate_avg": "fwd_avg_bulk_rate",
    "bwd_bytes_bulk_avg": "bwd_avg_bytes_bulk",
    "bwd_packet_bulk_avg": "bwd_avg_packets_bulk",
    "bwd_bulk_rate_avg": "bwd_avg_bulk_rate",
    "fwd_init_win_bytes": "init_win_bytes_forward",
    "bwd_init_win_bytes": "init_win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
    "fwd_seg_size_min": "min_seg_size_forward",
}
METADATA = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp"]


def read_flows(path, features):
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.reader(source, strict=True)
        columns = [re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
                   for name in next(reader, [])]
        columns = [ALIASES.get(name, name) for name in columns]
        if len(set(columns)) != len(columns):
            raise ValueError("Duplicate CSV headers after feature mapping")
        expected = set(features) | set(METADATA) | {"label"}
        if set(columns) != expected:
            raise ValueError(f"Unexpected flow schema. Missing {sorted(expected - set(columns))}. "
                             f"Extra {sorted(set(columns) - expected)}.")
        rows = list(reader)
    if not rows or any(len(row) != len(columns) for row in rows):
        raise ValueError("Expected nonempty flow data with the exact CSV column count")
    frame = pd.DataFrame(rows, columns=columns)
    values = frame.loc[:, features].replace({"": np.nan, "NaN": np.nan})
    values = values.apply(pd.to_numeric, errors="raise").astype("float64")
    values = values.replace([np.inf, -np.inf], np.nan)
    if not ((values["total_fwd_packets"] > 0) & (values["total_backward_packets"] > 0)).any():
        raise ValueError("CICFlowMeter produced no flow with packets in both directions")
    return frame.loc[:, METADATA].copy(), values


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def score(flow_csv, output, model_root=MODEL_ROOT):
    tasks = ("binary", "multiclass")
    model_dirs = {task: model_root / f"cicids_closedset_{task}" for task in tasks}
    training = {task: json.loads((directory / "training.json").read_text())
                for task, directory in model_dirs.items()}
    features = training["binary"]["features"]
    if len(set(features)) != 76 or training["multiclass"]["features"] != features:
        raise ValueError("The two training manifests must agree on the ordered 76 features")
    predictions, values = read_flows(flow_csv, features)
    predictions.insert(0, "flow_row", range(1, len(values) + 1))
    predictions["expected_label"] = "BENIGN"
    summary = {
        "experiment": "benign HTTP smoke test",
        "flows": len(values),
        "features": len(features),
        "flows_with_both_directions": int(
            ((values["total_fwd_packets"] > 0) & (values["total_backward_packets"] > 0)).sum()
        ),
        "missing_values": {name: int(count) for name, count in values.isna().sum().items() if count},
        "raw_csv_sha256": sha256(flow_csv),
        "models": {},
    }
    for task, directory in model_dirs.items():
        trained_version = training[task]["versions"]["scikit-learn"]
        if sklearn.__version__ != trained_version:
            raise ValueError(f"{task} model needs scikit-learn {trained_version}; "
                             f"found {sklearn.__version__}")
        path = directory / "model.joblib"
        bundle = joblib.load(path)
        if list(bundle["features"]) != features or bundle["task"] != task:
            raise ValueError(f"{task} bundle disagrees with its training manifest")
        pipeline = bundle["pipeline"]
        labels = pipeline.predict(values)
        benign_index = list(pipeline.classes_).index("BENIGN")
        predictions[f"{task}_prediction"] = labels
        predictions[f"{task}_benign_probability"] = pipeline.predict_proba(values)[:, benign_index]
        alerts = int((labels != "BENIGN").sum())
        summary["models"][task] = {
            "model_sha256": sha256(path),
            "scikit_learn_version": trained_version,
            "false_alarms": alerts,
            "benign_flows": len(values),
            "prediction_counts": {label: int(count) for label, count
                                  in pd.Series(labels).value_counts().items()},
        }

    values.to_csv(output / "features.csv", index=False, mode="x")
    predictions.to_csv(output / "predictions.csv", index=False, mode="x")
    with (output / "summary.json").open("x") as stream:
        json.dump(summary, stream, indent=2)
        stream.write("\n")
    print(f"Scored {len(values)} BENIGN flows with both saved models.")
    for task in tasks:
        print(f"{task}: {summary['models'][task]['false_alarms']}/{len(values)} false alarms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flow_csv", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--models", type=Path, default=MODEL_ROOT, help="Directory containing both frozen model bundles")
    args = parser.parse_args()
    score(args.flow_csv, args.output, args.models)
