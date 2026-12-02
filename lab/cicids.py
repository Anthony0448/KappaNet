"""CICIDS2017 supervised baselines: strict days or class-covered exact groups."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from lab.common import ROOT, cli_entry, digest, save_json, utc_now, versions
from lab.learning import metrics

DAYS = {
    "Monday": "train",
    "Tuesday": "train",
    "Wednesday": "train",
    "Thursday": "validation",
    "Friday": "test",
}
DROP = {
    "destination_port",
    "source_port",
    "source_ip",
    "destination_ip",
    "flow_id",
    "timestamp",
    "protocol",
}


def column_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")


def clean_label(value: str) -> str:
    value = value.strip()
    if value.startswith("Web Attack"):
        for suffix in ["Brute Force", "Sql Injection", "XSS"]:
            if value.endswith(suffix):
                return "Web Attack - " + suffix
    return value


def partition(filename: str) -> str:
    for day, split in DAYS.items():
        if filename.startswith(day):
            return split
    raise ValueError(f"Unknown source day: {filename}")


def read_chunks(path: Path, require_label: bool = True):
    with path.open(encoding="utf-8-sig", newline="") as source:
        original = next(csv.reader(source))
    headers = [column_name(c) for c in original]
    if headers.count("label") > 1 or (require_label and headers.count("label") != 1):
        raise ValueError("Expected exactly one Label column")
    # Integer headers preserve duplicate columns for explicit verification.
    for frame in pd.read_csv(
        path,
        names=range(len(headers)),
        header=0,
        chunksize=100000,
        encoding="utf-8-sig",
        index_col=False,
        on_bad_lines="error",
    ):
        selected = {}
        for index, name in enumerate(headers):
            if name == "label":
                continue
            numeric = pd.to_numeric(frame[index], errors="raise")
            if name in selected:
                if name != "fwd_header_length" or not numeric.equals(selected[name]):
                    raise ValueError(f"Conflicting or unexpected duplicate column: {name}")
            else:
                selected[name] = numeric
        features = pd.DataFrame({k: v for k, v in selected.items() if k not in DROP})
        features = features.astype("float64").replace([np.inf, -np.inf], np.nan)
        # Canonical missing and signed zero representations for exact measurement hashes.
        array = features.to_numpy(copy=True)
        array[np.isnan(array)] = np.nan
        array[array == 0] = 0.0
        features = pd.DataFrame(array, columns=features.columns)
        labels = (
            frame[headers.index("label")].astype("string").str.strip()
            if "label" in headers
            else pd.Series(pd.NA, index=frame.index, dtype="string")
        )
        yield features, labels.reset_index(drop=True), dict(zip(original, headers))


def prepare(
    source: Path,
    output: Path,
    seed: int = 42,
    benign_cap: int = 100000,
    attack_cap: int = 25000,
    protocol: str = "day-held-out",
    min_class_size: int = 100,
) -> dict:
    if protocol not in ("day-held-out", "closed-set"):
        raise ValueError("Unknown preparation protocol")
    if output.exists():
        raise ValueError("Prepared output exists; choose a new output directory")
    if min(benign_cap, attack_cap) < 1:
        raise ValueError("Training caps must be positive")
    files = sorted(
        source.glob("*.csv"),
        key=lambda p: (
            list(DAYS).index(next((d for d in DAYS if p.name.startswith(d)), "Monday")),
            p.name,
        ),
    )
    if not files:
        raise ValueError("No CICIDS CSVs found")
    output.mkdir(parents=True)
    stage = output / "staging"
    stage.mkdir()
    metadata, sources, reference, label_map = [], [], None, {}
    for path in files:
        split = partition(path.name)
        sources.append(
            dict(
                file=path.name,
                sha256=digest(path),
                **(
                    {"partition": split}
                    if protocol == "day-held-out"
                    else {"original_day_role": split}
                ),
            )
        )
        for chunk, (features, labels, _) in enumerate(read_chunks(path)):
            if reference is None:
                reference = list(features)
            elif list(features) != reference:
                raise ValueError("Feature schema differs across CSVs")
            original = labels.dropna().unique()
            label_map.update({str(v): clean_label(str(v)) for v in original})
            labels = labels.map(lambda v: clean_label(v) if pd.notna(v) and v else None)
            valid = labels.notna()
            hashes = [hashlib.sha256(row.tobytes()).digest() for row in features.to_numpy()]
            name = f"{len(metadata):04d}"
            joblib.dump(features, stage / f"{name}.joblib", compress=1)
            metadata.append(
                pd.DataFrame(
                    dict(
                        hash=hashes,
                        label=labels,
                        valid=valid,
                        partition=split,
                        chunk=name,
                        row=np.arange(len(features)),
                        source=path.name,
                        record_index=chunk * 100000 + np.arange(len(features)),
                    )
                )
            )
        logging.info("Imported %s", path.name)
    meta = pd.concat(metadata, ignore_index=True)
    counts_before = meta.groupby(["partition", "label"]).size().to_dict()
    valid_meta = meta[meta.valid]
    closed_audit = None
    if protocol == "closed-set":
        from lab.cicids_closedset import assign

        clean, conflicting, duplicates, closed_audit = assign(meta, seed, min_class_size)
    else:
        # Later-day labels must never change training membership.
        conflicting = pd.Series(False, index=meta.index)
        for split in ("train", "validation", "test"):
            local = valid_meta[valid_meta.partition == split]
            counts = local.groupby("hash", sort=False).label.nunique()
            bad = set(counts[counts > 1].index)
            conflicting.loc[local.index] = local.hash.isin(bad)
        clean = valid_meta[~conflicting.loc[valid_meta.index]]
        duplicate_mask = clean.hash.duplicated(keep="first")
        duplicates = clean[duplicate_mask].partition.value_counts().to_dict()
        clean = clean[~duplicate_mask]
    complete_assignments = clean.copy() if protocol == "closed-set" else None
    train_rows = clean[clean.partition == "train"]
    sampled = []
    for label, group in train_rows.groupby("label", sort=True):
        cap = benign_cap if label == "BENIGN" else attack_cap
        sampled.append(group.sample(n=min(cap, len(group)), random_state=seed))
    clean = pd.concat([*sampled, clean[clean.partition != "train"]]).sort_index()
    if protocol == "closed-set":
        from lab.cicids_closedset import assert_disjoint

        assert_disjoint(clean)
        save_json(output / "closed_set_audit.json", closed_audit)
        complete_assignments["fingerprint"] = complete_assignments.hash.map(bytes.hex)
        complete_assignments["used_for_model"] = complete_assignments.index.isin(clean.index)
        complete_assignments[
            [
                "fingerprint",
                "label",
                "partition",
                "source",
                "record_index",
                "multiplicity",
                "used_for_model",
            ]
        ].to_csv(output / "split_assignments.csv", index=False)
    source_partitions = {
        name: sorted(clean.loc[clean.partition == name, "source"].unique())
        for name in ("train", "validation", "test")
    }
    frames = {name: [] for name in ("train", "validation", "test")}
    for chunk, selected in clean.groupby("chunk", sort=False):
        features = joblib.load(stage / f"{chunk}.joblib")
        for split, rows in selected.groupby("partition"):
            values = features.iloc[rows.row.to_numpy()].copy()
            values["label"] = rows.label.to_numpy()
            frames[split].append(values)
    artifacts = {}
    distributions = {}
    for split, pieces in frames.items():
        if not pieces:
            raise ValueError(f"Empty {split} partition")
        frame = pd.concat(pieces, ignore_index=True)
        if (frame.label == "BENIGN").all() or not (frame.label == "BENIGN").any():
            raise ValueError(f"{split} must contain benign and attack examples")
        destination = output / f"{split}.joblib"
        joblib.dump(frame, destination, compress=1)
        artifacts[split] = digest(destination)
        distributions[split] = frame.label.value_counts().to_dict()
    manifest = dict(
        created=utc_now(),
        sources=sources,
        features=reference,
        source_label_mapping=label_map,
        protocol=protocol,
        partitions=DAYS
        if protocol == "day-held-out"
        else {"method": "stratified exact groups", "train": 0.7, "validation": 0.15, "test": 0.15},
        closed_set=closed_audit,
        source_files_by_partition=source_partitions,
        artifact_hashes=artifacts,
        seed=seed,
        sampling=dict(benign_cap=benign_cap, per_attack_cap=attack_cap),
        class_distribution=distributions,
        invalid_labels=int((~meta.valid).sum()),
        conflicting_rows=int(conflicting.sum()),
        duplicates_removed=duplicates,
        rows_before_cleaning={f"{a}/{b}": int(n) for (a, b), n in counts_before.items()},
        limitations=[
            "No timestamps/session IDs: connection independence cannot be verified.",
            "Attack classes concentrated by day; held-out classes can be absent from training.",
            "Exact deduplication does not eliminate near duplicates or related flows.",
        ],
    )
    if protocol == "closed-set":
        manifest["limitations"] = [
            "Within-dataset classification: files/days contribute to multiple partitions.",
            "Exact feature groups are not connection or session groups; near duplicates may cross splits.",
            "Ambiguous groups and rare classes are excluded; deduplication changes class frequencies.",
            "This task is not directly comparable to unseen-attack day-held-out evaluation.",
        ]
        manifest["supported_classes"] = sorted(closed_audit["eligible_classes"])
        manifest["excluded_classes"] = closed_audit["excluded_classes"]
    save_json(output / "manifest.json", manifest)
    # Keep only selected-row identities as a compact split audit; staging is reproducible input cache.
    if protocol == "closed-set":
        quarantine = meta.loc[
            conflicting, ["partition", "source", "record_index", "label", "hash"]
        ].copy()
        quarantine["fingerprint"] = quarantine.pop("hash").map(bytes.hex)
        quarantine.rename(columns={"partition": "original_day_role"}).to_csv(
            output / "conflicts.csv", index=False
        )
    else:
        meta.loc[conflicting, ["partition", "chunk", "row", "label"]].to_csv(
            output / "conflicts.csv", index=False
        )
    audit_columns = ["partition", "chunk", "row", "source", "record_index", "label"]
    if protocol == "closed-set":
        clean = clean.copy()
        clean["fingerprint"] = clean.hash.map(bytes.hex)
        audit_columns += ["fingerprint", "multiplicity"]
    clean[audit_columns].to_csv(output / "selected_rows.csv", index=False)
    return manifest


def load_split(data: Path, split: str, manifest: dict) -> pd.DataFrame:
    path = data / f"{split}.joblib"
    if digest(path) != manifest["artifact_hashes"][split]:
        raise ValueError("Prepared artifact hash mismatch")
    return joblib.load(path)


def targets(frame: pd.DataFrame, task: str) -> pd.Series:
    return (
        frame.label
        if task == "multiclass"
        else frame.label.map(lambda value: "BENIGN" if value == "BENIGN" else "ATTACK")
    )


def train(
    data: Path, output: Path, task: str, trees: int = 200, jobs: int = 2, seed: int = 42
) -> dict:
    if output.exists():
        raise ValueError("Model directory exists; choose a new output directory")
    manifest = json.loads((data / "manifest.json").read_text())
    frame = load_split(data, "train", manifest)
    features = manifest["features"]
    if manifest.get("protocol") == "closed-set":
        expected = set(manifest["supported_classes"])
        if any(set(counts) != expected for counts in manifest["class_distribution"].values()):
            raise ValueError("Closed-set class coverage is incomplete")
    model = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=trees, class_weight="balanced", random_state=seed, n_jobs=jobs
                ),
            ),
        ]
    )
    start = time.perf_counter()
    model.fit(frame[features], targets(frame, task))
    bundle = dict(
        pipeline=model,
        task=task,
        protocol=manifest.get("protocol", "day-held-out"),
        features=features,
        seed=seed,
        parameters=dict(trees=trees, jobs=jobs, class_weight="balanced"),
        training_seconds=time.perf_counter() - start,
        versions=versions(),
        manifest_sha256=digest(data / "manifest.json"),
        training_labels=sorted(frame.label.unique()),
        training_records=len(frame),
        training_distribution=frame.label.value_counts().to_dict(),
    )
    output.mkdir(parents=True)
    joblib.dump(bundle, output / "model.joblib", compress=1)
    metadata = {k: v for k, v in bundle.items() if k != "pipeline"}
    save_json(output / "training.json", metadata)
    logging.info("Trained %s on %s records in %.2fs", task, len(frame), bundle["training_seconds"])
    return metadata


def evaluate(
    data: Path, model_path: Path, output: Path, split: str, decision_policy: Path | None = None
) -> dict:
    if split not in ("validation", "test"):
        raise ValueError("Evaluate only held-out data")
    if output.exists():
        raise ValueError("Report directory exists; choose a fresh output")
    bundle = joblib.load(model_path)
    if bundle["manifest_sha256"] != digest(data / "manifest.json"):
        raise ValueError("Training/data provenance mismatch")
    manifest = json.loads((data / "manifest.json").read_text())
    if bundle.get("protocol", "day-held-out") != manifest.get("protocol", "day-held-out"):
        raise ValueError("Model/dataset protocol mismatch")
    frame = load_split(data, split, manifest)
    if manifest.get("protocol") == "closed-set" and set(frame.label) != set(
        bundle["training_labels"]
    ):
        raise ValueError("Closed-set evaluation class coverage mismatch")
    start = time.perf_counter()
    policy = None
    if decision_policy:
        from lab.thresholds import attack_scores, load_policy, predictions

        policy = load_policy(decision_policy, bundle, model_path)
        if policy.get("validation_sha256") != manifest["artifact_hashes"]["validation"]:
            raise ValueError("Decision-policy validation provenance mismatch")
        predicted = predictions(
            attack_scores(bundle["pipeline"], frame[bundle["features"]]), policy["threshold"]
        )
    else:
        predicted = bundle["pipeline"].predict(frame[bundle["features"]])
    duration = time.perf_counter() - start
    truth = targets(frame, bundle["task"])
    classes = sorted(set(truth) | set(predicted))
    report = metrics(truth, predicted, classes)
    unknown = ~frame.label.isin(bundle["training_labels"])
    report.update(
        task=bundle["task"],
        protocol=manifest.get("protocol", "day-held-out"),
        partition=split,
        records=len(frame),
        training_records=bundle["training_records"],
        feature_count=len(bundle["features"]),
        class_distribution=frame.label.value_counts().to_dict(),
        training_seconds=bundle["training_seconds"],
        prediction_seconds=duration,
        unsupported_original_labels=sorted(frame.loc[unknown, "label"].unique()),
        original_label_coverage=float((~unknown).mean()),
        unsupported_records=int(unknown.sum()),
        model_sha256=digest(model_path),
        manifest_sha256=bundle["manifest_sha256"],
        limitations=manifest["limitations"],
    )
    rows = []
    for label, group in frame.groupby("label", sort=True):
        indices = group.index.to_numpy()
        expected = (
            label
            if bundle["task"] == "multiclass"
            else ("BENIGN" if label == "BENIGN" else "ATTACK")
        )
        rows.append(
            dict(
                original_label=label,
                records=len(group),
                seen_in_training=label in bundle["training_labels"],
                recall=float(np.mean(predicted[indices] == expected)),
            )
        )
    report["decision_policy"] = policy
    report["decision_policy_sha256"] = digest(decision_policy) if decision_policy else None
    report["evaluation_context"] = (
        "within-dataset classification; session independence unverified"
        if manifest.get("protocol") == "closed-set"
        else "retrospective; Friday results previously inspected"
        if split == "test"
        else "validation"
    )
    report["recall_by_original_label"] = rows
    report["training_distribution"] = bundle["training_distribution"]
    report["source_files_by_partition"] = manifest.get("source_files_by_partition") or {
        name: [item["file"] for item in manifest["sources"] if item["partition"] == name]
        for name in ("train", "validation", "test")
    }
    report["cleaning"] = {
        key: manifest[key] for key in ("conflicting_rows", "duplicates_removed", "invalid_labels")
    }

    output.mkdir(parents=True)
    save_json(output / "metrics.json", report)
    pd.Series({k: v for k, v in report.items() if isinstance(v, (str, int, float))}).to_csv(
        output / "metrics.csv"
    )
    pd.DataFrame(report["per_class"]).transpose().to_csv(output / "classification_report.csv")
    pd.DataFrame(report["confusion_matrix"], index=classes, columns=classes).to_csv(
        output / "confusion_matrix.csv"
    )
    pd.DataFrame(rows).to_csv(output / "recall_by_attack.csv", index=False)
    pd.Series(report["false_positive_rate_per_class"]).to_csv(output / "false_positive_rates.csv")
    importance = pd.Series(
        bundle["pipeline"]["classifier"].feature_importances_, index=bundle["features"]
    ).sort_values(ascending=False)
    importance.to_csv(output / "feature_importance.csv")
    # Bundled fonts avoid slow system font discovery and keep exported charts reproducible.
    os.environ.setdefault("MPL_IGNORE_SYSTEM_FONTS", "1")
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import ConfusionMatrixDisplay

    fig, ax = plt.subplots(figsize=(max(7, len(classes) * 1.1), max(6, len(classes) * 0.9)))
    ConfusionMatrixDisplay(np.array(report["confusion_matrix"]), display_labels=classes).plot(
        ax=ax, colorbar=False
    )
    ax.tick_params(axis="x", labelrotation=65)
    fig.tight_layout()
    fig.savefig(output / "confusion_matrix.png", dpi=150)
    plt.close(fig)
    fig, ax = plt.subplots(figsize=(9, 7))
    importance.head(20).sort_values().plot.barh(ax=ax)
    fig.tight_layout()
    fig.savefig(output / "feature_importance.png", dpi=150)
    plt.close(fig)
    logging.info(
        "%s %s: accuracy %.4f, macro-F1 %.4f, unseen original labels %s",
        bundle["task"],
        split,
        report["accuracy"],
        report["macro_f1"],
        report["unsupported_original_labels"],
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    prep = subs.add_parser("prepare")
    prep.add_argument("--input", type=Path, default=ROOT / "data/raw")
    prep.add_argument(
        "--output", type=Path, help="New prepared dataset directory; default follows protocol"
    )
    prep.add_argument("--protocol", choices=["day-held-out", "closed-set"], default="day-held-out")
    prep.add_argument("--min-class-size", type=int, default=100)
    prep.add_argument("--benign-cap", type=int, default=100000)
    prep.add_argument("--attack-cap", type=int, default=25000)
    fit = subs.add_parser("train")
    fit.add_argument("--data", type=Path, default=ROOT / "data/cicids_strict")
    fit.add_argument("--output", type=Path, required=True)
    fit.add_argument("--task", choices=["binary", "multiclass"], default="binary")
    fit.add_argument("--trees", type=int, default=200)
    fit.add_argument("--jobs", type=int, default=2)
    score = subs.add_parser("evaluate")
    score.add_argument("--data", type=Path, default=ROOT / "data/cicids_strict")
    score.add_argument("--model", type=Path, required=True)
    score.add_argument("--output", type=Path, required=True)
    score.add_argument("--split", choices=["validation", "test"], default="validation")
    predict = subs.add_parser("predict")
    predict.add_argument("--model", type=Path, required=True)
    predict.add_argument("--input", type=Path, required=True)
    predict.add_argument("--output", type=Path, required=True)
    score.add_argument("--decision-policy", type=Path)
    predict.add_argument("--decision-policy", type=Path)
    tune_parser = subs.add_parser("tune-threshold")
    tune_parser.add_argument("--data", type=Path, default=ROOT / "data/cicids_strict")
    tune_parser.add_argument("--model", type=Path, required=True)
    tune_parser.add_argument("--output", type=Path, required=True)
    tune_parser.add_argument("--max-fpr", type=float, default=0.001)
    args = parser.parse_args()
    if args.action == "tune-threshold":
        from lab.thresholds import tune

        tune(args.data, args.model, args.output, args.max_fpr)
    elif args.action == "prepare":
        prepare(
            args.input,
            args.output
            or ROOT
            / ("data/cicids_closedset" if args.protocol == "closed-set" else "data/cicids_strict"),
            benign_cap=args.benign_cap,
            attack_cap=args.attack_cap,
            protocol=args.protocol,
            min_class_size=args.min_class_size,
        )
    elif args.action == "train":
        train(args.data, args.output, args.task, args.trees, args.jobs)
    elif args.action == "evaluate":
        evaluate(args.data, args.model, args.output, args.split, args.decision_policy)
    else:
        if args.output.exists() or args.output.resolve() == args.input.resolve():
            raise ValueError("Prediction output must be a new file")
        bundle = joblib.load(args.model)
        policy = None
        if args.decision_policy:
            from lab.thresholds import attack_scores, load_policy, predictions

            policy = load_policy(args.decision_policy, bundle, args.model)
        outputs = []
        for frame, _, _ in read_chunks(args.input, require_label=False):
            if list(frame) != bundle["features"]:
                raise ValueError("Prediction feature schema mismatch")
            predicted = (
                predictions(attack_scores(bundle["pipeline"], frame), policy["threshold"])
                if policy
                else bundle["pipeline"].predict(frame)
            )
            outputs.append(pd.DataFrame(dict(prediction=predicted)))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        pd.concat(outputs, ignore_index=True).to_csv(args.output, index=False)


if __name__ == "__main__":
    cli_entry(main)
