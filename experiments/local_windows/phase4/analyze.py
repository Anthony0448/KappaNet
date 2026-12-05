"""Fit on Phase 4 development data or score a fresh challenge with a frozen bundle."""
import argparse
import json
import platform
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from archive import COLLECTION_FILES, digest, read_capture, source_hashes
from features import BASE, CANDIDATE_GAPS_NS, CLUSTER, DEFINITIONS, EXPANDED, combined
from plan import PROTOCOL, ROLE, VOLUMES, WINDOW_NS

PHASE3_SHA = "bd75a828f11cbcd422f6126d448322a12db172c4b4e912ff4795ef5e70532d18"
PACKAGED_REFERENCE = Path(__file__).with_name("phase3_reference.joblib")
FEATURES = {"base": BASE, "expanded": EXPANDED, "cluster": CLUSTER, "combined": EXPANDED + CLUSTER}


def make_frame(rows, gap):
    return pd.DataFrame([{**{key: value for key, value in row.items() if key != "syn_ns"},
                          **combined(row["syn_ns"], gap)} for row in rows])


def logistic(train, columns):
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)).fit(train[columns], train.label)


def scoring(entry, frame):
    columns = entry["features"]
    kind = entry["kind"]
    if kind == "rule":
        return frame[columns[0]].to_numpy()
    if kind == "isolation":
        return -entry["model"].score_samples(frame[columns])
    return entry["model"].predict_proba(frame[columns])[:, 1]


def cutoff(scores):
    return float(np.quantile(scores, 0.95, method="higher"))


def choose_gap(rows):
    # Group by training session. Calibration and both held-out sets never enter this function.
    rows = [row for row in rows if row["split"] == "train"]
    folds = []
    objectives = {}
    for gap in CANDIDATE_GAPS_NS:
        frame = make_frame(rows, gap)
        for session in sorted(frame.session.unique()):
            train = frame[frame.session != session]
            held = frame[frame.session == session]
            entry = {"kind": "logistic", "features": CLUSTER, "model": logistic(train, CLUSTER)}
            threshold = cutoff(scoring(entry, train[train.label == 0]))
            alert = scoring(entry, held) > threshold
            positive = held.label == 1
            low = held.volume.isin((6, 10))
            nonidle = held.volume > 0
            folds.append({"gap_ns": gap, "held_training_session": session, "threshold": threshold,
                          "low_volume_TP": int((alert & positive & low).sum()),
                          "nonidle_FP": int((alert & ~positive & nonidle).sum()),
                          "TP": int((alert & positive).sum())})
        selected = folds[-frame.session.nunique():]
        objectives[gap] = (sum(row["low_volume_TP"] for row in selected),
                           -sum(row["nonidle_FP"] for row in selected),
                           sum(row["TP"] for row in selected), -gap)
    return max(objectives, key=objectives.get), folds


def fit(frame, phase3_path):
    train = frame[frame.split == "train"]
    benign_train = train[train.label == 0]
    calibration = frame[(frame.split == "val") & (frame.label == 0)]
    entries = {name: {"kind": "rule", "features": [field]} for name, field in (
        ("total_rule", "total"), ("peak_rule", "peak"), ("cluster_rule", "cluster_rule_score"),
    )}
    for name, columns in FEATURES.items():
        entries["logistic_" + name] = {"kind": "logistic", "features": columns,
                                       "model": logistic(train, columns)}
    entries["isolation_expanded"] = {
        "kind": "isolation", "features": EXPANDED,
        "model": IsolationForest(random_state=42).fit(benign_train[EXPANDED]),
    }
    for entry in entries.values():
        entry["threshold"] = cutoff(scoring(entry, calibration))
    if phase3_path is not None:
        if digest(phase3_path.read_bytes()) != PHASE3_SHA:
            raise ValueError("Phase 3 reference is not the audited frozen development bundle")
        reference = joblib.load(phase3_path)["entries"]["logistic_expanded"]
        if list(reference["features"]) != EXPANDED or reference["kind"] != "classifier":
            raise ValueError("Phase 3 reference schema does not match")
        entries["phase3_frozen_logistic"] = {**reference, "kind": "logistic"}
    return entries


def versions():
    return {"python": platform.python_version(), "numpy": np.__version__, "pandas": pd.__version__,
            "scikit-learn": sklearn.__version__, "joblib": joblib.__version__}


def contract():
    return {"protocol": PROTOCOL, "window_ns": WINDOW_NS, "endpoints": ROLE,
            "schemas": FEATURES, "gap_grid_ns": list(CANDIDATE_GAPS_NS),
            "comparator": ">", "calibration_quantile": 0.95,
            "source_sha256": source_hashes((*COLLECTION_FILES, "features.py", "analyze.py",
                                           "requirements.txt")),
            "numeric_versions": {name: version for name, version in versions().items() if name != "python"}}


def summary(frame, scores, threshold, method, group):
    positive = frame.label.to_numpy(dtype=bool)
    alert = scores > threshold
    tp, fp = int((alert & positive).sum()), int((alert & ~positive).sum())
    positives = int(positive.sum())
    negatives = len(frame) - positives
    return {"method": method, "group": group, "threshold": threshold, "windows": len(frame),
            "TP": tp, "FN": positives - tp, "FP": fp, "TN": negatives - fp,
            "recall": tp / positives if positives else None,
            "false_alarm_rate": fp / negatives if negatives else None,
            "precision": tp / (tp + fp) if tp + fp else None,
            "average_precision": float(average_precision_score(positive, scores))
            if positives and negatives else None}


def evaluate(entries, frame, output):
    predictions = frame.reset_index(drop=True).copy()
    indices = {"overall": predictions.index,
               "nonidle": predictions.index[predictions.volume > 0],
               "low_volume_6_10": predictions.index[predictions.volume.isin([6, 10])]}
    for columns in ("session", "profile", "volume", ["profile", "volume"]):
        name = "+".join(columns) if isinstance(columns, list) else columns
        indices.update({f"{name}={group}": subset.index
                        for group, subset in predictions.groupby(columns, sort=True)})
    metrics = []
    pairs = []
    for name, entry in entries.items():
        scores = scoring(entry, predictions)
        threshold = entry["threshold"]
        predictions[name + "_score"] = scores
        predictions[name + "_alert"] = scores > threshold
        for group, index in indices.items():
            metrics.append(summary(predictions.loc[index], scores[index], threshold, name, group))
        for template, subset in predictions[predictions.volume > 0].groupby("template_id"):
            by_volume = subset.set_index("volume")
            pairs.append({"method": name, "session": subset.session.iloc[0],
                          "profile": subset.profile.iloc[0], "template_id": template,
                          **{f"score_{v}": by_volume.at[v, name + "_score"] for v in VOLUMES},
                          **{f"alert_{v}": by_volume.at[v, name + "_alert"] for v in VOLUMES}})
    predictions.to_csv(output / "predictions.csv", index=False)
    pd.DataFrame(pairs).to_csv(output / "volume_pairs.csv", index=False)
    table = pd.DataFrame(metrics)
    table.to_csv(output / "metrics.csv", index=False)
    print(table[table.group == "overall"].to_string(index=False))


def duplicate_audit(frame, training_vectors):
    audit = []
    for name, columns in FEATURES.items():
        for split, subset in frame.groupby("split"):
            vectors = list(subset[columns].itertuples(index=False, name=None))
            audit.append({"schema": name, "split": split, "rows": len(vectors),
                          "unique_vectors": len(set(vectors)),
                          "rows_seen_in_development_train": sum(
                              vector in training_vectors[name] for vector in vectors
                          ) if training_vectors else None})
    return audit


def analyze(archive, output, bundle_path=None, phase3_path=None):
    stage, rows, manifest = read_capture(archive)
    if (stage == "challenge") != (bundle_path is not None):
        raise ValueError("Use --bundle only with a challenge capture; challenge scoring requires it")
    if phase3_path is not None and stage != "development":
        raise ValueError("--phase3-bundle applies only to development")
    capture_hash = digest(archive.read_bytes())
    metadata = {"stage": stage, "environment": versions(), "capture_sha256": capture_hash,
                "collection_manifest": manifest, "contract": contract()}
    cv = None
    entries = None
    training_vectors = None
    if stage == "development":
        gap, cv = choose_gap(rows)
        frame = make_frame(rows, gap)
        reference = phase3_path or (PACKAGED_REFERENCE if PACKAGED_REFERENCE.exists() else None)
        entries = fit(frame, reference)
        training_vectors = {name: set(frame.loc[frame.split == "train", columns].itertuples(index=False, name=None))
                            for name, columns in FEATURES.items()}
        calibration = frame[(frame.split == "val") & (frame.label == 0)]
        metadata["calibration"] = [
            summary(calibration, scoring(entry, calibration), entry["threshold"], name, "calibration_benign")
            for name, entry in entries.items()
        ]
        metadata["phase3_reference_sha256"] = PHASE3_SHA if reference else None
    elif stage == "challenge":
        bundle = joblib.load(bundle_path)  # Only a trusted local Phase 4 development bundle.
        if (bundle["metadata"]["stage"] != "development" or bundle["metadata"]["contract"] != contract()
                or bundle["metadata"]["capture_sha256"] == capture_hash
                or bundle["gap_ns"] not in CANDIDATE_GAPS_NS):
            raise ValueError("Expected a compatible frozen Phase 4 development bundle")
        gap, entries = bundle["gap_ns"], bundle["entries"]
        frame = make_frame(rows, gap)
        training_vectors = bundle["training_vectors"]
        metadata["bundle_sha256"] = digest(bundle_path.read_bytes())
        metadata["development_capture_sha256"] = bundle["metadata"]["capture_sha256"]
        metadata["phase3_reference_sha256"] = bundle["metadata"]["phase3_reference_sha256"]
    else:
        gap = CANDIDATE_GAPS_NS[1]  # Feature plumbing only. No selection or fitting on smoke captures.
        frame = make_frame(rows, gap)

    metadata["cluster_gap_ns"] = gap
    output.mkdir(parents=True, exist_ok=False)
    frame.to_csv(output / "windows.csv", index=False)
    schema = {"window": "[marker, marker + 10 seconds)", "cluster_gap_ns": gap,
              "zero_policy": "Undefined numeric features are zero; spacing_cv_defined disambiguates spacing CV",
              "ordered_schemas": FEATURES,
              "definitions": {name: {"type": dtype, "unit": unit, "formula": formula}
                              for name, (dtype, unit, formula) in DEFINITIONS.items()}}
    (output / "feature_schema.json").write_text(json.dumps(schema, indent=2) + "\n")
    pd.DataFrame(duplicate_audit(frame, training_vectors)).to_csv(output / "duplicates.csv", index=False)
    if cv is not None:
        pd.DataFrame(cv).to_csv(output / "gap_selection.csv", index=False)
        metadata["thresholds"] = {name: entry["threshold"] for name, entry in entries.items()}
        joblib.dump({"gap_ns": gap, "entries": entries, "metadata": metadata,
                     "training_vectors": training_vectors}, output / "bundle.joblib")
        evaluate(entries, frame[frame.split == "test"], output)
    elif entries is not None:
        metadata["thresholds"] = {name: entry["threshold"] for name, entry in entries.items()}
        evaluate(entries, frame, output)
    else:
        print(f"Smoke validation passed for {len(frame)} windows and {frame.total.sum()} SYN observations")
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bundle", type=Path, help="Frozen Phase 4 development bundle for challenge scoring")
    parser.add_argument("--phase3-bundle", type=Path, help="Audited Phase 3 reference if absent from package")
    args = parser.parse_args()
    analyze(args.capture, args.output, args.bundle, args.phase3_bundle)
