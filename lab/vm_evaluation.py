"""Independent labeled lab-flow evaluation with frozen CICIDS models."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from lab.common import ROOT, digest, epoch, identifier, load_config, save_json
from lab.dataset import flow_tuple
from lab.extraction import CONTRACT, TIMESTAMP_FORMAT, extract_one, read_features
from lab.mixed_scenarios import LABELS as SCENARIOS
from lab.pcap import validate_pcap
from lab.schema import CIC_FEATURES
from lab.windows import assemble

META = ["row_id", "experiment_id", "scenario", "label", "source_row"]


def flow_label(row: dict, run: dict) -> tuple[str | None, str]:
    """Match a complete exported flow to exactly one successful journal operation."""
    clock = run["traffic"]["clock"]
    offset, uncertainty = clock["offset"], clock["uncertainty"]
    start = pd.to_datetime(row["timestamp"], format=TIMESTAMP_FORMAT, utc=True).timestamp()
    duration = float(row["flow_duration"]) / 1_000_000
    if not math.isfinite(start) or not math.isfinite(duration) or duration < 0:
        return None, "invalid_time"
    # True start lies in [start, start+1) because Java truncates subsecond timestamps.
    end = start + 1 + duration
    if start < run["start"] - uncertainty or end > run["end"] + uncertainty:
        return None, "scenario_boundary"
    key = flow_tuple(row)
    reverse = (key[2], key[3], key[0], key[1], key[4])
    candidates = []
    for operation in run["traffic"]["operations"]:
        if "src_port" not in operation or flow_tuple(operation) not in (key, reverse):
            continue
        lo = epoch(operation["start"]) + offset - uncertainty
        hi = epoch(operation["end"]) + offset + 2 + uncertainty
        if start + 1 >= lo and start <= hi and end <= hi + 1:
            candidates.append(operation)
    if len(candidates) != 1:
        return None, "unmatched_or_ambiguous_operation"
    if not candidates[0].get("success"):
        return None, "failed_operation"
    label = candidates[0].get("label") if run["scenario"] == "mixed" else SCENARIOS[run["scenario"]]
    if label not in SCENARIOS.values():
        return None, "unsupported_label"
    return label, "matched"


def build(manifests: Path, pcaps: Path, output: Path, cfg: dict, *, campaign: bool = False) -> dict:
    if output.exists():
        raise ValueError("Output exists; choose a fresh directory")
    for path in [] if campaign else manifests.glob("*.traffic.json"):
        journal = json.loads(path.read_text())
        if journal.get("scenario") not in SCENARIOS:
            raise ValueError("Evaluation accepts only BENIGN and PortScan journals")
        clock = journal.get("clock", {})
        if (
            not all(
                type(clock.get(k)) in (int, float) and math.isfinite(clock[k])
                for k in ("offset", "uncertainty")
            )
            or clock["uncertainty"] < 0
        ):
            raise ValueError("Invalid clock mapping")
    if campaign:
        from lab.mixed_io import load_runs

        runs = load_runs(pcaps)
    else:
        runs = assemble(manifests, pcaps, cfg)
    seeds = set()
    for run in runs:
        identifier(run["experiment_id"])
        traffic = run["traffic"]
        if run["scenario"] != "mixed" and (
            run["scenario"] not in SCENARIOS or traffic.get("label") != SCENARIOS[run["scenario"]]
        ):
            raise ValueError("Evaluation accepts only BENIGN and PortScan journals")
        seed = traffic["random_seed"]
        if seed in seeds:
            raise ValueError("Evaluation runs must have globally unique seeds")
        seeds.add(seed)
        clock = traffic["clock"]
        if (
            not all(
                type(clock[k]) in (int, float) and math.isfinite(clock[k])
                for k in ("offset", "uncertainty")
            )
            or clock["uncertainty"] < 0
        ):
            raise ValueError("Invalid clock mapping")
        for op in traffic["operations"]:
            if epoch(op["end"]) < epoch(op["start"]):
                raise ValueError("Operation ends before it starts")
        validation = validate_pcap(pcaps / run["capture_file"])
        if validation["sha256"] != run["pcap_sha256"]:
            raise ValueError("PCAP hash mismatch")
    output.mkdir(parents=True)
    accepted, quarantine, provenance = [], [], []
    for run in runs:
        folder = output / "extractions" / run["experiment_id"]
        csv = extract_one(pcaps / run["capture_file"], folder)
        frame = read_features(csv)
        extraction = json.loads(csv.with_suffix(".extraction.json").read_text())
        if any(extraction.get(k) != v for k, v in CONTRACT.items()):
            raise ValueError("Unsupported extraction contract")
        if extraction["pcap"]["sha256"] != run["pcap_sha256"] or extraction[
            "output_sha256"
        ] != digest(csv):
            raise ValueError("Extraction hash mismatch")
        for index, row in enumerate(frame.to_dict("records")):
            label, reason = flow_label(row, run)
            meta = dict(
                row_id=f"{run['experiment_id']}:{index}",
                experiment_id=run["experiment_id"],
                scenario=next((k for k, v in SCENARIOS.items() if v == label), run["scenario"]),
                source_row=index,
            )
            if label is None:
                quarantine.append({**meta, "reason": reason})
            else:
                accepted.append({**{c: row[c] for c in CIC_FEATURES}, **meta, "label": label})
        provenance.append({**run, "extraction": extraction})
    save_json(output / "quarantine.json", quarantine)
    if not accepted:
        raise ValueError("No unambiguous flows; inspect quarantine.json")
    frame = pd.DataFrame(accepted)
    frame.to_csv(output / "flows.csv", index=False)
    metadata = {
        "features": list(CIC_FEATURES),
        "metadata": META,
        "dataset_sha256": digest(output / "flows.csv"),
        "flows": len(frame),
        "quarantined": len(quarantine),
        "class_counts": frame.label.value_counts().to_dict(),
        "run_counts": frame.groupby("label").experiment_id.nunique().to_dict(),
        "accepted_by_run": frame.experiment_id.value_counts().to_dict(),
        "provenance": provenance,
        "context": "External lab evaluation; no retraining or threshold selection",
    }
    save_json(output / "manifest.json", metadata)
    return metadata


def report_metrics(truth, predicted) -> dict:
    classes = sorted(set(truth) | set(predicted))
    indices = {label: i for i, label in enumerate(classes)}
    matrix = np.zeros((len(classes), len(classes)), dtype=int)
    for actual, decision in zip(truth, predicted, strict=True):
        matrix[indices[actual], indices[decision]] += 1
    per_class = {}
    for i, label in enumerate(classes):
        tp = int(matrix[i, i])
        fn = int(matrix[i, :].sum()) - tp
        fp = int(matrix[:, i].sum()) - tp
        tn = int(matrix.sum()) - tp - fn - fp
        per_class[label] = {
            "support": tp + fn,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        }
    return {
        "classes": classes,
        "confusion_matrix": matrix.tolist(),
        "per_class": per_class,
        "accuracy": float(np.mean(np.asarray(truth) == np.asarray(predicted))),
    }


def evaluate(data: Path, output: Path, models: dict[str, Path]) -> dict:
    if output.exists():
        raise ValueError("Output exists; choose a fresh directory")
    manifest = json.loads((data / "manifest.json").read_text())
    csv = data / "flows.csv"
    if digest(csv) != manifest["dataset_sha256"] or manifest["features"] != list(CIC_FEATURES):
        raise ValueError("Dataset hash or feature schema mismatch")
    frame = pd.read_csv(csv)
    if set(frame.columns) != set(CIC_FEATURES) | set(META) or frame.empty:
        raise ValueError("Invalid labeled flow schema")
    if frame[META].isna().any().any() or frame.row_id.duplicated().any():
        raise ValueError("Missing metadata or duplicate row IDs")
    if (
        not set(frame.label) <= set(SCENARIOS.values())
        or "BENIGN" not in set(frame.label)
        or frame.label.nunique() < 2
        or not frame.scenario.map(SCENARIOS).eq(frame.label).all()
    ):
        raise ValueError(
            "Evaluation requires BENIGN and at least one supported attack with consistent scenarios"
        )
    x = (
        frame[list(CIC_FEATURES)]
        .apply(pd.to_numeric, errors="raise")
        .replace([np.inf, -np.inf], np.nan)
    )
    reports, hashes = {}, {}
    predictions = frame[META].copy()
    for task in ("binary", "multiclass"):
        # Load only locally trusted joblib bundles.
        bundle = joblib.load(models[task])
        if bundle["task"] != task or bundle["features"] != list(CIC_FEATURES):
            raise ValueError("Model task or ordered feature schema mismatch")
        if not set(frame.label) <= set(bundle["training_labels"]):
            raise ValueError("Model lacks required original training categories")
        predicted = bundle["pipeline"].predict(x)
        predictions[task] = predicted
        truth = (
            frame.label
            if task == "multiclass"
            else frame.label.map(lambda label: "BENIGN" if label == "BENIGN" else "ATTACK")
        )
        reports[task] = report_metrics(truth, predicted)
        reports[task]["by_run"] = {
            str(run): report_metrics(truth.iloc[group.index], predicted[group.index])
            for run, group in frame.groupby("experiment_id")
        }
        reports[task]["unobserved_training_categories"] = sorted(
            set(bundle["training_labels"]) - set(frame.label)
        )
        reports[task]["by_scenario"] = {
            str(scenario): report_metrics(truth.iloc[group.index], predicted[group.index])
            for scenario, group in frame.groupby("scenario")
        }
        hashes[task] = digest(models[task])
    result = {
        "models_sha256": hashes,
        "dataset_sha256": digest(csv),
        "manifest_sha256": digest(data / "manifest.json"),
        "flows": len(frame),
        "runs": frame.experiment_id.nunique(),
        "run_counts": frame.groupby("label").experiment_id.nunique().to_dict(),
        "class_counts": frame.label.value_counts().to_dict(),
        "quarantined": manifest["quarantined"],
        "metrics": reports,
        "scenario_counts": frame.scenario.value_counts().to_dict(),
        "response_observations": [
            {
                "experiment_id": run["experiment_id"],
                "label": op.get("label"),
                "max_response_seconds": op["max_response_seconds"],
                "mean_response_seconds": op["mean_response_seconds"],
            }
            for run in manifest.get("provenance", [])
            for op in run.get("traffic", {}).get("operations", [])
            if "max_response_seconds" in op
        ],
        "limitations": [
            "Only observed bounded lab scenarios evaluated; reference labels do not imply original-tool parity or successful exploitation",
            "Flow rows from the same connection/run are correlated",
            "Feature-name compatibility does not certify CICIDS2017 numerical parity",
            "Undefined metrics are null; no performance pass threshold is imposed",
        ],
    }
    output.mkdir(parents=True)
    predictions.to_csv(output / "predictions.csv", index=False)
    save_json(output / "metrics.json", result)
    return result


def build_main():
    parser = argparse.ArgumentParser(description="Build external labeled full-flow data")
    parser.add_argument("--manifests", type=Path)
    parser.add_argument("--campaign", type=Path, help="Unpacked automixed-v1 receiver bundle")
    parser.add_argument("--pcaps", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    args = parser.parse_args()
    if args.campaign:
        if args.manifests or args.pcaps:
            parser.error("--campaign cannot be combined with --manifests/--pcaps")
        build(args.campaign, args.campaign, args.output, {}, campaign=True)
    else:
        if not args.manifests or not args.pcaps:
            parser.error("Supply --campaign or both --manifests and --pcaps")
        build(args.manifests, args.pcaps, args.output, load_config(args.config))


def evaluate_main():
    parser = argparse.ArgumentParser(description="Evaluate both frozen CICIDS models on VM flows")
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    for task in ("binary", "multiclass"):
        parser.add_argument(
            f"--{task}-model",
            type=Path,
            default=ROOT / f"models/cicids_closedset_{task}/model.joblib",
        )
    args = parser.parse_args()
    evaluate(
        args.data,
        args.output,
        {task: getattr(args, f"{task}_model") for task in ("binary", "multiclass")},
    )
