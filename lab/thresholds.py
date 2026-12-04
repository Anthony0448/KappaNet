"""Validation-only operating-point selection for an unchanged binary model."""

from __future__ import annotations

import json
import logging
import os
from decimal import ROUND_FLOOR, Decimal
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from lab.common import digest, save_json, utc_now
from lab.learning import metrics

RULE = "maximize TP under integer FP budget; then minimize FP; then maximize threshold"


def attack_scores(pipeline, features: pd.DataFrame) -> np.ndarray:
    classes = list(pipeline.classes_)
    if len(classes) != 2 or set(classes) != {"ATTACK", "BENIGN"}:
        raise ValueError("A binary ATTACK/BENIGN classifier is required")
    probabilities = np.asarray(pipeline.predict_proba(features), dtype=float)
    if (
        probabilities.shape != (len(features), 2)
        or not np.isfinite(probabilities).all()
        or (probabilities < 0).any()
        or (probabilities > 1).any()
        or not np.allclose(probabilities.sum(axis=1), 1, rtol=0, atol=1e-8)
    ):
        raise ValueError("Malformed classifier probabilities")
    return probabilities[:, classes.index("ATTACK")]


def predictions(scores: np.ndarray, threshold: float) -> np.ndarray:
    scores = np.asarray(scores, dtype=float)
    if (
        scores.ndim != 1
        or not np.isfinite(scores).all()
        or (scores < 0).any()
        or (scores > 1).any()
        or not np.isfinite(threshold)
        or not 0 <= threshold <= np.nextafter(1.0, np.inf)
    ):
        raise ValueError("Invalid attack scores or threshold")
    return np.where(scores >= threshold, "ATTACK", "BENIGN")


def select_threshold(truth, scores, max_fpr: float) -> tuple[dict, pd.DataFrame]:
    truth = np.asarray(truth)
    scores = np.asarray(scores, dtype=float)
    predictions(scores, 0.5)  # Validate without silently clipping malformed scores.
    if truth.ndim != 1 or truth.shape != scores.shape or set(truth) != {"ATTACK", "BENIGN"}:
        raise ValueError("Validation requires both classes with matching one-dimensional scores")
    if isinstance(max_fpr, bool) or not np.isfinite(max_fpr) or not 0 <= max_fpr <= 1:
        raise ValueError("max_fpr must be finite and between zero and one")
    order = np.argsort(-scores, kind="stable")
    ranked = scores[order]
    attacks = truth[order] == "ATTACK"
    ends = np.r_[np.flatnonzero(ranked[:-1] != ranked[1:]), len(ranked) - 1]
    tp = np.r_[0, np.cumsum(attacks)[ends]].astype(int)
    fp = np.r_[0, np.cumsum(~attacks)[ends]].astype(int)
    positive, negative = int(attacks.sum()), int((~attacks).sum())
    thresholds = np.r_[np.nextafter(ranked[0], np.inf), ranked[ends]]
    precision = np.divide(tp, tp + fp, out=np.zeros(len(tp), dtype=float), where=(tp + fp) > 0)
    recall = tp / positive
    f1 = np.divide(
        2 * precision * recall,
        precision + recall,
        out=np.zeros(len(tp), dtype=float),
        where=(precision + recall) > 0,
    )
    curve = pd.DataFrame(
        dict(
            threshold=thresholds,
            tp=tp,
            fp=fp,
            tn=negative - fp,
            fn=positive - tp,
            precision=precision,
            recall=recall,
            f1=f1,
            fpr=fp / negative,
        )
    )
    budget = int((Decimal(str(max_fpr)) * negative).to_integral_value(rounding=ROUND_FLOOR))
    curve["feasible"] = curve.fp <= budget
    chosen = (
        curve[curve.feasible]
        .sort_values(["tp", "fp", "threshold"], ascending=[False, True, False])
        .iloc[0]
    )
    selected = {
        k: (int(chosen[k]) if k in ("tp", "fp", "tn", "fn") else float(chosen[k]))
        for k in ("threshold", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr")
    }
    selected.update(
        max_false_positives=budget,
        negative_records=negative,
        positive_records=positive,
        no_attacks_detected=selected["tp"] == 0,
    )
    return selected, curve


def load_policy(path: Path, bundle: dict, model_path: Path) -> dict:
    policy = json.loads(path.read_text())
    if (
        policy.get("version") != 1
        or policy.get("operator") != ">="
        or policy.get("task") != "binary"
        or bundle["task"] != "binary"
        or policy.get("model_sha256") != digest(model_path)
        or policy.get("manifest_sha256") != bundle["manifest_sha256"]
        or policy.get("features") != bundle["features"]
    ):
        raise ValueError("Decision-policy task/schema/provenance mismatch")
    if not isinstance(policy.get("threshold"), (int, float)):
        raise ValueError("Missing or invalid decision-policy threshold")
    predictions(np.array([0.0]), policy["threshold"])
    return policy


def tune(data: Path, model_path: Path, output: Path, max_fpr: float = 0.001) -> dict:
    # Imports here avoid a module-level cycle with the existing evaluation CLI.
    from lab.cicids import load_split, targets

    if output.exists():
        raise ValueError("Threshold output exists; choose a fresh directory")
    bundle = joblib.load(model_path)
    manifest_path = data / "manifest.json"
    if bundle["task"] != "binary" or digest(manifest_path) != bundle["manifest_sha256"]:
        raise ValueError("Binary model/data provenance mismatch")
    manifest = json.loads(manifest_path.read_text())
    frame = load_split(data, "validation", manifest)  # Never load training or test rows.
    truth = targets(frame, "binary")
    scores = attack_scores(bundle["pipeline"], frame[bundle["features"]])
    selected, curve = select_threshold(truth, scores, max_fpr)
    policy = dict(
        version=1,
        task="binary",
        created=utc_now(),
        operator=">=",
        threshold=selected["threshold"],
        max_fpr=max_fpr,
        selection_rule=RULE,
        selected=selected,
        features=bundle["features"],
        model_sha256=digest(model_path),
        manifest_sha256=bundle["manifest_sha256"],
        selection_partition="validation",
        validation_sha256=manifest["artifact_hashes"]["validation"],
        limitations=[
            "The validation FPR budget does not guarantee performance on new data.",
            "Friday has already been inspected; comparisons are retrospective.",
            "Correlated flows do not establish session-independent error bounds.",
        ],
    )
    output.mkdir(parents=True)
    policy_path = output / "decision_policy.json"
    save_json(policy_path, policy)
    policy_path.chmod(0o444)  # Refuse overwrite in CLI and discourage accidental manual edits.
    curve.to_csv(output / "thresholds.csv", index=False)
    rows = []
    summaries = []
    for name, predicted in [
        ("original", bundle["pipeline"].predict(frame[bundle["features"]])),
        ("selected", predictions(scores, selected["threshold"])),
    ]:
        report = metrics(truth, predicted, ["ATTACK", "BENIGN"])
        report["decision_policy_sha256"] = digest(policy_path) if name == "selected" else None
        report["no_attacks_detected"] = bool(not np.any(predicted == "ATTACK"))
        save_json(output / f"{name}_validation.json", report)
        summaries.append(
            dict(
                policy=name,
                precision=report["per_class"]["ATTACK"]["precision"],
                recall=report["per_class"]["ATTACK"]["recall"],
                f1=report["per_class"]["ATTACK"]["f1-score"],
                fpr=report["false_positive_rate"],
                macro_f1=report["macro_f1"],
            )
        )
        for label, group in frame.groupby("label", sort=True):
            idx = group.index.to_numpy()
            rows.append(
                dict(
                    policy=name,
                    original_label=label,
                    records=len(idx),
                    recall=float(
                        np.mean(predicted[idx] == ("BENIGN" if label == "BENIGN" else "ATTACK"))
                    ),
                )
            )
    pd.DataFrame(rows).to_csv(output / "recall_by_original_label.csv", index=False)
    pd.DataFrame(summaries).to_csv(output / "comparison.csv", index=False)
    os.environ.setdefault("MPL_IGNORE_SYSTEM_FONTS", "1")
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    for name, x, xlabel, y, ylabel in [
        ("precision_recall", "recall", "Attack recall", "precision", "Attack precision"),
        ("recall_fpr", "fpr", "Benign false-positive rate", "recall", "Attack recall"),
    ]:
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.plot(curve[x], curve[y])
        ax.scatter([selected[x]], [selected[y]], label="Selected validation policy", color="red")
        if x == "fpr":
            ax.axvline(max_fpr, linestyle="--", label="Validation FPR budget")
        ax.set(xlabel=xlabel, ylabel=ylabel)
        ax.legend()
        fig.tight_layout()
        fig.savefig(output / f"{name}.png", dpi=160)
        plt.close(fig)
    logging.info(
        "Selected threshold %.10g: TP=%d FP=%d (budget %d), recall %.4f, FPR %.6f",
        policy["threshold"],
        selected["tp"],
        selected["fp"],
        selected["max_false_positives"],
        selected["recall"],
        selected["fpr"],
    )
    if selected["no_attacks_detected"]:
        logging.warning("Feasible policy detects no attacks and is not a useful detector")
    return policy
