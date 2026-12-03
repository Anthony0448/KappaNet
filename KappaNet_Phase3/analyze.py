"""Fit once on development data, then score fresh challenge captures."""
import argparse
import hashlib
import io
import json
import platform
import re
import zipfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, confusion_matrix
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from extract import extract
from sender import PROFILES

BASE = ["total", "peak", "peak_share", "active_seconds", "std_per_second"]
EXPANDED = BASE + ["mean_gap", "std_gap", "longest_gap", "rolling_peak", "rolling_share"]


def read_capture(path):
    with zipfile.ZipFile(path) as archive:
        stage = archive.read("stage.txt").decode().strip()
        layouts = {"smoke": (["smoke"], 1),
                   "development": (["train"] * 3 + ["val"] * 2 + ["test"] * 3, 3),
                   "challenge": (["challenge"] * 5, 4)}
        if stage not in layouts:
            raise ValueError("Unknown collection stage")
        splits, repeats = layouts[stage]
        expected = sorted(f"{split}_{i}.pcap" for i, split in enumerate(splits))
        actual = sorted(n for n in archive.namelist() if n.endswith(".pcap"))
        if actual != expected:
            raise ValueError("Missing or unexpected session files")
        rows = []
        for name in actual:
            log = archive.read(name[:-5] + ".log")
            if not re.search(rb"^0 packets dropped by kernel\s*$", log, re.M):
                raise ValueError(f"Check packet drops in {name}")
            session = list(extract(io.BytesIO(archive.read(name)), name[:-5]))
            for profile in PROFILES:
                if sum(row["profile"] == profile for row in session) != repeats:
                    raise ValueError(f"Incomplete {profile} in {name}")
            rows.extend(session)
    return stage, pd.DataFrame(rows)


def score(entry, frame):
    kind = entry["kind"]
    if kind == "rule":
        return frame.peak.to_numpy()
    values = frame[entry["features"]]
    if kind == "isolation":
        return -entry["model"].score_samples(values)
    return entry["model"].predict_proba(values)[:, 1]


def fit(frame):
    train = frame[frame.split == "train"]
    benign = train[train.label == 0]
    calibration = frame[(frame.split == "val") & (frame.label == 0)]
    entries = {"peak_rule": {"kind": "rule", "features": ["peak"]}}
    for feature_name, features in [("base", BASE), ("expanded", EXPANDED)]:
        entries["logistic_" + feature_name] = {
            "kind": "classifier", "features": features,
            "model": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)).fit(
                train[features], train.label)}
        entries["isolation_" + feature_name] = {
            "kind": "isolation", "features": features,
            "model": IsolationForest(random_state=42).fit(benign[features])}
    for entry in entries.values():
        entry["threshold"] = float(np.quantile(score(entry, calibration), .95, method="higher"))
    return entries


def summarize(frame, scores, threshold, name, group):
    alerts = scores > threshold
    tn, fp, fn, tp = confusion_matrix(frame.label, alerts, labels=[0, 1]).ravel()
    return dict(method=name, group=group, threshold=threshold, windows=len(frame),
                TP=int(tp), FN=int(fn), FP=int(fp), TN=int(tn),
                recall=tp / (tp + fn) if tp + fn else None,
                false_alarm_rate=fp / (fp + tn) if fp + tn else None,
                precision=tp / (tp + fp) if tp + fp else None,
                average_precision=float(average_precision_score(frame.label, scores))
                if frame.label.nunique() == 2 else None)


def evaluate(entries, frame, output):
    predictions = frame.copy()
    metrics = []
    for name, entry in entries.items():
        scores = score(entry, frame)
        predictions[name + "_score"] = scores
        predictions[name + "_alert"] = scores > entry["threshold"]
        metrics.append(summarize(frame, scores, entry["threshold"], name, "overall"))
        for column in ["session", "profile"]:
            for value in frame[column].unique():
                mask = (frame[column] == value).to_numpy()
                metrics.append(summarize(frame.loc[mask], scores[mask], entry["threshold"],
                                         name, column + "=" + value))
    table = pd.DataFrame(metrics)
    table.to_csv(output / "metrics.csv", index=False)
    predictions.to_csv(output / "predictions.csv", index=False)
    print(table[table.group == "overall"].to_string(index=False))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bundle", type=Path, help="Your saved development bundle.joblib for challenge scoring")
    args = parser.parse_args()
    stage, frame = read_capture(args.archive)
    if stage == "challenge" and args.bundle is None:
        parser.error("Challenge scoring requires --bundle from development")
    if stage != "challenge" and args.bundle is not None:
        parser.error("--bundle applies only to challenge scoring")
    args.output.mkdir(parents=True, exist_ok=False)
    frame.to_csv(args.output / "windows.csv", index=False)
    metadata = dict(stage=stage, python=platform.python_version(), sklearn=sklearn.__version__,
                    numpy=np.__version__, pandas=pd.__version__,
                    archive_sha256=hashlib.sha256(args.archive.read_bytes()).hexdigest(),
                    script_sha256={name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                                   for name in ["analyze.py", "extract.py", "sender.py"]})
    if stage == "development":
        entries = fit(frame)
        bundle = dict(entries=entries, metadata=metadata)
        joblib.dump(bundle, args.output / "bundle.joblib")
        test = frame[frame.split == "test"]
    elif stage == "challenge":
        # Load only a bundle created by your own development run.
        bundle = joblib.load(args.bundle)
        if bundle["metadata"]["sklearn"] != sklearn.__version__:
            raise ValueError("Use the development scikit-learn version")
        entries = bundle["entries"]
        metadata["bundle_sha256"] = hashlib.sha256(args.bundle.read_bytes()).hexdigest()
        test = frame
    else:
        print("Smoke extraction passed:", len(frame), "windows")
    if stage != "smoke":
        evaluate(entries, test, args.output)
        metadata["thresholds"] = {name: entry["threshold"] for name, entry in entries.items()}
    (args.output / "metadata.json").write_text(json.dumps(metadata, indent=2))
    print(frame.groupby(["split", "profile"]).size())


if __name__ == "__main__":
    main()
