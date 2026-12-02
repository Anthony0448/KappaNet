"""Offline Random Forest with persisted experiment-level holdout and provenance."""

from __future__ import annotations

import argparse
import math
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline

from lab.common import ROOT, digest, save_json, utc_now, versions
from lab.dataset import validate_dataset


def experiment_split(frame: pd.DataFrame, seed: int) -> tuple[list[str], list[str]]:
    rng = np.random.default_rng(seed)
    train, test = [], []
    for _, group in frame.groupby("label", sort=True):
        runs = np.array(sorted(group.experiment_id.unique()))
        if len(runs) < 3:
            raise ValueError("Need at least three independent experiments per original class")
        rng.shuffle(runs)
        count = max(1, math.ceil(len(runs) * 0.25))
        test.extend(runs[:count].tolist())
        train.extend(runs[count:].tolist())
    if set(train) & set(test):
        raise ValueError("Experiment split overlaps")
    return sorted(train), sorted(test)


def numerical(frame: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    return frame[features].apply(pd.to_numeric, errors="raise").replace([np.inf, -np.inf], np.nan)


def labels(frame: pd.DataFrame, task: str) -> pd.Series:
    return (
        frame.label
        if task == "multiclass"
        else frame.label.map(lambda x: "BENIGN" if x == "BENIGN" else "ATTACK")
    )


def train(
    dataset: Path, output: Path, task: str, seed: int, parameters: dict | None = None
) -> dict:
    frame, features = validate_dataset(dataset, dataset.with_suffix(".schema.json"))
    validation = []
    if "observation_id" in frame:
        training, validation, heldout = window_split(frame, seed)
    else:
        training, heldout = experiment_split(frame, seed)
    parameters = parameters or {}
    defaults = dict(
        n_estimators=200,
        random_state=seed,
        class_weight="balanced",
        n_jobs=-1,
        max_depth=None,
        min_samples_leaf=1,
    )
    defaults.update(parameters)
    train_rows = frame[frame.experiment_id.isin(training)]
    y = labels(train_rows, task)
    if y.nunique() < 2:
        raise ValueError("Training needs at least two classes")
    if output.exists():
        raise ValueError("Model output exists; choose a new path")
    x = numerical(train_rows, features)
    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            (
                "classifier",
                RandomForestClassifier(**defaults),
            ),
        ]
    )
    started = time.perf_counter()
    pipeline.fit(x, y)
    duration = time.perf_counter() - started
    bundle = {
        "pipeline": pipeline,
        "features": features,
        "task": task,
        "seed": seed,
        "dataset_sha256": digest(dataset),
        "train_experiments": training,
        "test_experiments": heldout,
        "validation_experiments": validation,
        "representation": "windows" if "observation_id" in frame else "flows",
        "counts": {
            "train": len(train_rows),
            "validation": int(frame.experiment_id.isin(validation).sum()),
            "test": int(frame.experiment_id.isin(heldout).sum()),
            "features": len(features),
        },
        "class_distribution": {
            name: frame[frame.experiment_id.isin(ids)].label.value_counts().to_dict()
            for name, ids in [("train", training), ("validation", validation), ("test", heldout)]
        },
        "training_seconds": duration,
        "effective_forest_parameters": defaults,
        "training_parameters": defaults,
        "created": utc_now(),
        "versions": versions(),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, output)
    metadata = {k: v for k, v in bundle.items() if k != "pipeline"}
    save_json(output.with_suffix(".json"), metadata)
    return metadata


def metrics(y, predicted, classes: list[str]) -> dict:
    matrix = confusion_matrix(y, predicted, labels=classes)
    rates = {}
    total = int(matrix.sum())
    for index, name in enumerate(classes):
        fp = int(matrix[:, index].sum() - matrix[index, index])
        tn = total - int(matrix[index, :].sum()) - fp
        rates[name] = fp / (fp + tn) if fp + tn else None
    return {
        "accuracy": accuracy_score(y, predicted),
        "precision": precision_score(y, predicted, average="macro", zero_division=0),
        "recall": recall_score(y, predicted, average="macro", zero_division=0),
        "macro_f1": f1_score(y, predicted, average="macro", zero_division=0),
        "weighted_f1": f1_score(y, predicted, average="weighted", zero_division=0),
        "per_class": classification_report(
            y, predicted, labels=classes, output_dict=True, zero_division=0
        ),
        "confusion_matrix": matrix.tolist(),
        "classes": classes,
        "false_positive_rate_per_class": rates,
        "false_positive_rate": rates.get("ATTACK"),
    }


def evaluate(dataset: Path, model_path: Path, output: Path, partition: str = "test") -> dict:
    # joblib is pickle-based: accept only locally trusted model files.
    bundle = joblib.load(model_path)
    frame, features = validate_dataset(dataset, dataset.with_suffix(".schema.json"))
    if digest(dataset) != bundle["dataset_sha256"] or features != bundle["features"]:
        raise ValueError("Evaluation dataset differs from the saved training/split provenance")
    if set(bundle["train_experiments"]) & set(bundle["test_experiments"]):
        raise ValueError("Model split overlaps")
    if partition not in ("test", "validation"):
        raise ValueError("Unknown evaluation partition")
    selected = (
        bundle["test_experiments"]
        if partition == "test"
        else bundle.get("validation_experiments", [])
    )
    test = frame[frame.experiment_id.isin(selected)]
    if test.empty:
        raise ValueError("No held-out experiments")
    started = time.perf_counter()
    predicted = bundle["pipeline"].predict(numerical(test, features))
    elapsed = time.perf_counter() - started
    y = labels(test, bundle["task"])
    classes = list(bundle["pipeline"].classes_)
    report = metrics(y, predicted, classes)
    report["partition"] = partition
    report["evaluated_experiments"] = selected
    report["counts"] = bundle.get("counts", {})
    report["class_distribution"] = bundle.get("class_distribution", {})
    report["observation_ids"] = test.observation_id.tolist() if "observation_id" in test else []
    report.update(
        training_seconds=bundle["training_seconds"],
        prediction_seconds=elapsed,
        test_flows=len(test),
        test_experiments=selected,
        dataset_sha256=digest(dataset),
        model_sha256=digest(model_path),
        task=bundle["task"],
        limitations=[
            "Small simulated lab data cannot establish real-world detection quality.",
            "Flows within an experiment are correlated; metrics weight flows.",
            "HTTP_BURST is bounded high activity, not CICIDS2017 DoS Hulk.",
        ],
        small_dataset_warning=len(test) < 1000 or len(bundle["test_experiments"]) < 15,
    )
    output.mkdir(parents=True, exist_ok=True)
    save_json(output / "metrics.json", report)
    pd.Series({k: v for k, v in report.items() if isinstance(v, (str, int, float))}).to_csv(
        output / "metrics.csv", header=["value"]
    )
    pd.DataFrame(report["per_class"]).transpose().to_csv(output / "classification_report.csv")
    pd.DataFrame(report["confusion_matrix"], index=classes, columns=classes).to_csv(
        output / "confusion_matrix.csv"
    )
    pd.Series(report["false_positive_rate_per_class"]).to_csv(
        output / "false_positive_rates.csv", header=["rate"]
    )
    importance = pd.Series(
        bundle["pipeline"]["classifier"].feature_importances_, index=features
    ).sort_values(ascending=False)
    importance.to_csv(output / "feature_importance.csv", header=["importance"])
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import ConfusionMatrixDisplay

    fig, ax = plt.subplots(figsize=(7, 6))
    ConfusionMatrixDisplay(np.array(report["confusion_matrix"]), display_labels=classes).plot(
        ax=ax, colorbar=False
    )
    ax.tick_params(axis="x", labelrotation=25)
    fig.tight_layout()
    fig.savefig(output / "confusion_matrix.png", dpi=160)
    plt.close(fig)
    fig, ax = plt.subplots(figsize=(8, 6))
    importance.head(15).sort_values().plot.barh(ax=ax)
    ax.set_xlabel("Random Forest impurity importance (biased toward variable features)")
    fig.tight_layout()
    fig.savefig(output / "feature_importance.png", dpi=160)
    plt.close(fig)
    (output / "report.txt").write_text(
        f"Task: {bundle['task']}\nHeld-out runs: {len(selected)}\n"
        f"Flows: {len(test)}\nMacro-F1: {report['macro_f1']:.4f}\n"
        + "\n".join(report["limitations"])
        + "\n"
    )
    return report


def window_split(frame: pd.DataFrame, seed: int) -> tuple[list[str], list[str], list[str]]:
    runs = frame[["experiment_id", "label", "seed"]].drop_duplicates()
    if runs.experiment_id.duplicated().any() or runs.seed.duplicated().any():
        raise ValueError("Each independent run must have one globally unique traffic seed")
    rng = np.random.default_rng(seed)
    training, validation, test = [], [], []
    for _, group in runs.groupby("label", sort=True):
        ids = np.array(sorted(group.experiment_id))
        if len(ids) < 6:
            raise ValueError(
                "Need six independent captures per original class for train/validation/test"
            )
        rng.shuffle(ids)
        test.extend(ids[:2].tolist())
        validation.extend(ids[2:3].tolist())
        training.extend(ids[3:].tolist())
    return sorted(training), sorted(validation), sorted(test)


def train_main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=["random_forest"], default="random_forest")
    parser.add_argument("--task", choices=["binary", "multiclass"], default="binary")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/processed/combined.csv")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--trees", type=int, default=200)
    parser.add_argument("--max-depth", type=int)
    parser.add_argument("--min-samples-leaf", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=-1)
    parser.add_argument("--class-weight", choices=["balanced", "none"], default="balanced")
    args = parser.parse_args()
    train(
        args.dataset,
        args.output or ROOT / f"models/random_forest_{args.task}.joblib",
        args.task,
        args.seed,
        dict(
            n_estimators=args.trees,
            max_depth=args.max_depth,
            min_samples_leaf=args.min_samples_leaf,
            n_jobs=args.jobs,
            class_weight=None if args.class_weight == "none" else args.class_weight,
        ),
    )


def evaluate_main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=["random_forest"], default="random_forest")
    parser.add_argument("--task", choices=["binary", "multiclass"], default="binary")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/processed/combined.csv")
    parser.add_argument("--model-file", type=Path)
    parser.add_argument("--partition", choices=["test", "validation"], default="test")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    evaluate(
        args.dataset,
        args.model_file or ROOT / f"models/random_forest_{args.task}.joblib",
        args.output or ROOT / f"results/random_forest_{args.task}_{args.partition}",
        args.partition,
    )


def predict_main() -> None:
    parser = argparse.ArgumentParser(
        description="Predict already extracted numerical flow features"
    )
    parser.add_argument("--model-file", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.output.resolve() == args.input.resolve():
        raise ValueError("Prediction output must be a new file")
    bundle = joblib.load(args.model_file)
    frame = pd.read_csv(args.input)
    frame["prediction"] = bundle["pipeline"].predict(numerical(frame, bundle["features"]))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(args.output, index=False)
