"""Reproduce frozen VM scores and compare their inputs with training measurements."""

from __future__ import annotations

import argparse
import io
import json
import shlex
from collections import Counter
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import joblib
import numpy as np
import pandas as pd

from lab.archive_validation import archive_members, file_sha256
from lab.common import ROOT, epoch, utc_now, versions
from lab.extraction import CONTRACT, IDENTIFIER_ALIASES
from lab.mixed_scenarios import LABELS
from lab.schema import CIC_FEATURES, cic_column
from lab.vm_evaluation import META, flow_label, report_metrics

TASKS = ("binary", "multiclass")
QUANTILES = {"min": 0, "p01": 0.01, "p25": 0.25, "median": 0.5, "p75": 0.75, "p99": 0.99, "max": 1}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    import hashlib

    return hashlib.sha256(data).hexdigest()


def read_archive(path):
    """Read a bounded, path-checked result ZIP; never load executable objects from it."""
    with ZipFile(path) as archive:
        names = archive_members(archive)
        require(archive.testzip() is None, "Corrupt results archive")
        checks = json.loads(archive.read("checksums.json"))
        require(set(names) == set(checks) | {"checksums.json"}, "Results inventory mismatch")
        files = {name: archive.read(name) for name in names}
    for name, expected in checks.items():
        require(sha(files[name]) == expected, f"Results checksum mismatch: {name}")
    return files


def csv_bytes(data):
    return pd.read_csv(io.BytesIO(data), float_precision="round_trip")


def numeric(frame):
    return frame[list(CIC_FEATURES)].apply(pd.to_numeric, errors="raise").astype(float)


def same_measurements(left, right, message):
    require(
        left.shape == right.shape
        and np.allclose(left.to_numpy(), right.to_numpy(), rtol=1e-12, atol=1e-12, equal_nan=True),
        message,
    )


def verify_dataset(files):
    manifest = json.loads(files["dataset/manifest.json"])
    report = json.loads(files["evaluation/metrics.json"])
    bundle = json.loads(files["input_bundle.json"])
    quarantine = json.loads(files["dataset/quarantine.json"])
    frame = csv_bytes(files["dataset/flows.csv"])
    predictions = csv_bytes(files["evaluation/predictions.csv"])
    require(manifest["features"] == list(CIC_FEATURES), "Dataset feature order mismatch")
    require(manifest["metadata"] == META, "Dataset metadata schema mismatch")
    require(set(frame.columns) == set(CIC_FEATURES) | set(META), "Dataset column schema mismatch")
    require(
        [c for c in frame.columns if c in CIC_FEATURES] == list(CIC_FEATURES),
        "Dataset column feature order mismatch",
    )
    require(list(predictions.columns) == [*META, *TASKS], "Prediction schema mismatch")
    require(not frame.empty and not frame[META].isna().any().any(), "Empty/missing flow metadata")
    require(not frame.row_id.duplicated().any(), "Duplicate flow row IDs")
    require(frame[META].equals(predictions[META]), "Prediction row alignment mismatch")
    require(frame.scenario.map(LABELS).eq(frame.label).all(), "Inconsistent scenario labels")
    require(
        "BENIGN" in set(frame.label) and frame.label.nunique() > 1, "Missing evaluation classes"
    )
    digest = sha(files["dataset/flows.csv"])
    require(
        digest == manifest["dataset_sha256"] == report["dataset_sha256"],
        "Dataset provenance mismatch",
    )
    require(
        sha(files["dataset/manifest.json"]) == report["manifest_sha256"],
        "Manifest provenance mismatch",
    )
    require(len(frame) == manifest["flows"] == report["flows"], "Flow count mismatch")
    require(
        len(quarantine) == manifest["quarantined"] == report["quarantined"],
        "Quarantine count mismatch",
    )
    counts = frame.label.value_counts().to_dict()
    require(counts == manifest["class_counts"] == report["class_counts"], "Class count mismatch")
    require(
        frame.experiment_id.value_counts().to_dict() == manifest["accepted_by_run"],
        "Segment count mismatch",
    )
    runs = manifest["provenance"]
    require(len(runs) == report["runs"] == bundle["expected_segments"], "Run count mismatch")
    require(len({r["experiment_id"] for r in runs}) == len(runs), "Duplicate provenance runs")
    require(set(frame.experiment_id) <= {r["experiment_id"] for r in runs}, "Unknown flow segment")
    total = 0
    rebuilt_quarantine = []
    for run in runs:
        identifier = run["experiment_id"]
        clock = run["traffic"]["clock"]
        require(
            np.isfinite(clock["offset"])
            and np.isfinite(clock["uncertainty"])
            and clock["uncertainty"] >= 0,
            "Invalid journal clock mapping",
        )
        for operation in run["traffic"]["operations"]:
            require(
                operation["label"] in LABELS.values()
                and (
                    "scenario_id" not in operation
                    or LABELS.get(operation["scenario_id"]) == operation["label"]
                ),
                "Journal scenario label mismatch",
            )
            require(
                epoch(operation["end"]) >= epoch(operation["start"]),
                "Invalid journal operation interval",
            )
        stem = Path(run["capture_file"]).stem
        base = PurePosixPath("dataset/extractions") / identifier
        sidecar = json.loads(files[str(base / f"{stem}.extraction.json")])
        require(sidecar == run["extraction"], "Extraction provenance mismatch")
        require(
            all(sidecar.get(k) == v for k, v in CONTRACT.items()), "Unsupported extraction contract"
        )
        require(sidecar["pcap"]["sha256"] == run["pcap_sha256"], "Capture provenance mismatch")
        normalized_bytes = files[str(base / f"{stem}.csv")]
        raw_bytes = files[str(base / sidecar["raw_output"])]
        require(sha(normalized_bytes) == sidecar["output_sha256"], "Normalized extraction mismatch")
        require(sha(raw_bytes) == sidecar["raw_output_sha256"], "Raw extraction mismatch")
        normalized = csv_bytes(normalized_bytes)
        raw = csv_bytes(raw_bytes)
        raw.columns = [IDENTIFIER_ALIASES.get(cic_column(c), cic_column(c)) for c in raw.columns]
        require(not raw.columns.duplicated().any(), "Duplicate raw extractor columns")
        same_measurements(numeric(raw), numeric(normalized), "Raw/normalized measurements differ")
        identifiers = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp"]
        require(raw[identifiers].equals(normalized[identifiers]), "Raw/normalized endpoints differ")
        require(len(normalized) == sidecar["flow_count"], "Extraction flow count mismatch")
        expected = {}
        for i, row in enumerate(normalized.to_dict("records")):
            label, reason = flow_label(row, run)
            row_id = f"{identifier}:{i}"
            if label is None:
                rebuilt_quarantine.append((row_id, identifier, i, reason))
            else:
                expected[row_id] = (i, label)
        accepted = frame[frame.experiment_id == identifier]
        require(set(accepted.row_id) == set(expected), "Accepted flow membership mismatch")
        for row in accepted.itertuples(index=False):
            require(
                (row.source_row, row.label) == expected[row.row_id],
                f"Reconstructed label differs: {row.row_id}",
            )
        same_measurements(
            numeric(accepted),
            numeric(normalized.iloc[accepted.source_row]),
            "Accepted flow measurements differ from extraction",
        )
        total += len(normalized)
    recorded = [(q["row_id"], q["experiment_id"], q["source_row"], q["reason"]) for q in quarantine]
    require(sorted(recorded) == sorted(rebuilt_quarantine), "Reconstructed quarantine differs")
    require(total == len(frame) + len(quarantine), "Missing extracted flows")
    return frame, predictions, manifest, report, bundle


def stats(values):
    values = np.asarray(values, dtype=float)
    finite = values[np.isfinite(values)]
    result = {
        "count": int(values.size),
        "missing": int(np.isnan(values).sum()),
        "infinite": int(np.isinf(values).sum()),
        "finite": int(finite.size),
        "constant": bool(finite.size and np.unique(finite).size == 1),
    }
    result.update(
        {
            name: float(np.quantile(finite, q)) if finite.size else None
            for name, q in QUANTILES.items()
        }
    )
    return result


def feature_shifts(training, frame, importances):
    """Compare finite values with training only; absent references stay undefined."""
    rows = []
    groups = [("overall", "ALL", training, frame)] + [
        ("category", label, training[training.label == label], frame[frame.label == label])
        for label in sorted(set(training.label) | set(frame.label))
    ]
    for scope, label, reference, observed in groups:
        for feature in CIC_FEATURES:
            before, after = stats(reference[feature]), stats(observed[feature])
            finite = observed.loc[np.isfinite(observed[feature]), feature]
            outside = None
            if before["finite"] and len(finite):
                outside = float(((finite < before["min"]) | (finite > before["max"])).mean())
            row = {
                "scope": scope,
                "category": label,
                "feature": feature,
                **{f"training_{k}": v for k, v in before.items()},
                **{f"vm_{k}": v for k, v in after.items()},
                "outside_training_range_fraction": outside,
            }
            for task in TASKS:
                row[f"{task}_importance"] = float(importances[task][feature])
            # Descriptive scale only: a training constant has no defined IQR scale.
            iqr = None if before["p75"] is None else before["p75"] - before["p25"]
            row["median_shift_training_iqr"] = (
                (after["median"] - before["median"]) / iqr
                if iqr and after["median"] is not None
                else None
            )
            rows.append(row)
    return pd.DataFrame(rows)


def probability_report(frame, truth, predicted, probabilities, classes):
    indices = {str(c): i for i, c in enumerate(classes)}
    true_probability = np.array([probabilities[i, indices[v]] for i, v in enumerate(truth)])
    ordered = np.sort(probabilities, axis=1)
    margin = ordered[:, -1] - ordered[:, -2]
    records = []
    groups = [("overall", "ALL", frame.index)]
    for scope, column in (("category", "label"), ("segment", "experiment_id")):
        groups.extend((scope, str(key), group.index) for key, group in frame.groupby(column))
    errors = np.asarray(truth) != predicted
    for scope, key, idx in groups:
        record = {
            "scope": scope,
            "group": key,
            "flows": len(idx),
            "errors": int(errors[idx].sum()),
            "true_class_probability": stats(true_probability[idx]),
            "top_two_probability_margin": stats(margin[idx]),
            "errors_max_probability": stats(probabilities[idx].max(axis=1)[errors[idx]]),
        }
        if "ATTACK" in indices:
            record["attack_probability"] = stats(probabilities[idx, indices["ATTACK"]])
        records.append(record)
    return {
        "classes": [str(c) for c in classes],
        "groups": records,
        "interpretation": "Raw forest vote probabilities; no calibration or threshold tuning",
    }


def collection_report(runs, frame):
    result = {}
    for label in sorted(
        set(frame.label) | {o["label"] for r in runs for o in r["traffic"]["operations"]}
    ):
        operations = [o for r in runs for o in r["traffic"]["operations"] if o["label"] == label]
        durations, gaps, peaks, ports = [], [], [], set()
        segment_counts = {}
        for run in runs:
            ops = [o for o in run["traffic"]["operations"] if o["label"] == label]
            if not ops:
                continue
            segment_counts[run["experiment_id"]] = len(ops)
            intervals = sorted((epoch(o["start"]), epoch(o["end"])) for o in ops)
            durations.extend(end - start for start, end in intervals)
            gaps.extend(np.diff([start for start, _ in intervals]).tolist())
            events = sorted(
                (time, change)
                for start, end in intervals
                if end > start
                for time, change in ((start, 1), (end, -1))
            )
            active = peak = 0
            for _, change in events:
                active += change
                peak = max(peak, active)
            peaks.append(peak)
            ports.update(o["dst_port"] for o in ops)
        counts = frame[frame.label == label].experiment_id.value_counts().to_dict()
        result[label] = {
            "accepted_flows": sum(counts.values()),
            "flows_by_segment": counts,
            "operations": len(operations),
            "operations_by_segment": segment_counts,
            "successful_operations": sum(bool(o.get("success")) for o in operations),
            "recorded_source_port_operations": sum("src_port" in o for o in operations),
            "recorded_requests": sum(o.get("requests", 0) for o in operations),
            "outcomes": dict(Counter(o.get("outcome", "unrecorded") for o in operations)),
            "implementations": sorted({o.get("implementation", "unrecorded") for o in operations}),
            "operation_duration_seconds": stats(durations),
            "start_gap_seconds": stats(gaps),
            "max_overlapping_operations_in_segment": max(peaks, default=0),
            "destination_ports": sorted(ports),
        }
    return result


def render_report(report, shifts):
    lines = [
        "VM evaluation diagnostic audit",
        "",
        "Verification: PASSED",
        f"Accepted flows: {report['flows']}; quarantined: {report['quarantined']}",
        f"Always-BENIGN accuracy: {report['always_benign_accuracy']:.2%}",
        "",
    ]
    for task, metrics in report["metrics"].items():
        lines.append(f"{task}: accuracy {metrics['accuracy']:.2%}")
    attack = report["metrics"]["binary"]["per_class"]["ATTACK"]
    lines.extend(
        [
            f"Binary attack recall: {attack['recall']:.2%}; benign false-positive rate: "
            f"{attack['false_positive_rate']:.2%}",
            "",
            "Collection evidence:",
        ]
    )
    for label, record in report["collection"].items():
        if label != "BENIGN":
            lines.append(
                f"- {label}: {record['accepted_flows']} accepted flows, "
                f"{len(record['operations_by_segment'])} segments, "
                f"{record['operations']} operations, at most "
                f"{record['max_overlapping_operations_in_segment']} overlapping operations."
            )
    lines.extend(["", "Important training features with VM distribution differences:"])
    overall = shifts[shifts.scope == "overall"].copy()
    overall["importance"] = overall[[f"{t}_importance" for t in TASKS]].max(axis=1)
    different = overall[
        (overall.median_shift_training_iqr.abs() >= 1)
        | (overall.outside_training_range_fraction > 0)
        | (overall.training_constant != overall.vm_constant)
    ]
    for row in different.sort_values("importance", ascending=False).head(12).itertuples():
        lines.append(
            f"- {row.feature}: training median {row.training_median:g}, "
            f"VM median {row.vm_median:g}; training range "
            f"[{row.training_min:g}, {row.training_max:g}]."
        )
    lines.extend(
        ["", "VM constants that varied in training (review extraction/workload semantics):"]
    )
    for row in (
        overall[(overall.vm_constant) & (~overall.training_constant)]
        .sort_values("importance", ascending=False)
        .head(12)
        .itertuples()
    ):
        lines.append(
            f"- {row.feature}: VM constant {row.vm_median:g}; "
            f"training median {row.training_median:g}, p99 {row.training_p99:g}."
        )
    lines.extend(
        [
            "",
            "Findings and corrective actions:",
            *[f"{i}. {action}" for i, action in enumerate(report["actions"], 1)],
            "",
            "Limitations:",
            *[f"- {s}" for s in report["limitations"]],
            "",
            "Reproduce:",
            report["command"],
            "",
        ]
    )
    return "\n".join(lines)


def audit(results, reference, output, models=None):
    results, reference, output = map(Path, (results, reference, output))
    require(not output.exists(), "Output exists; choose a fresh output directory")
    models = models or {t: ROOT / f"models/cicids_closedset_{t}/model.joblib" for t in TASKS}
    sources = {
        "results": results,
        "reference_manifest": reference / "manifest.json",
        "training_partition": reference / "train.joblib",
        **{f"{t}_model": Path(p) for t, p in models.items()},
    }
    hashes = {name: file_sha256(path) for name, path in sources.items()}
    files = read_archive(results)
    frame, saved, manifest, recorded, bundle = verify_dataset(files)
    reference_manifest = json.loads(sources["reference_manifest"].read_text())
    require(
        reference_manifest["features"] == list(CIC_FEATURES), "Reference feature order mismatch"
    )
    require(
        hashes["training_partition"] == reference_manifest["artifact_hashes"]["train"],
        "Training partition hash mismatch",
    )
    # Joblib inputs are locally trusted files only, never objects from the result ZIP.
    training = joblib.load(sources["training_partition"])
    require(list(training.columns) == [*CIC_FEATURES, "label"], "Training schema mismatch")
    training = training.copy()
    training[list(CIC_FEATURES)] = numeric(training)
    x = numeric(frame).replace([np.inf, -np.inf], np.nan)
    reports, probabilities, importances = {}, {}, {}
    for task in TASKS:
        digest = hashes[f"{task}_model"]
        require(
            digest == recorded["models_sha256"][task] == bundle["model_sha256"][task],
            f"{task} model hash mismatch",
        )
        model = joblib.load(sources[f"{task}_model"])
        require(
            model["task"] == task and model["features"] == list(CIC_FEATURES),
            f"{task} model task or feature order mismatch",
        )
        require(
            model["manifest_sha256"] == hashes["reference_manifest"],
            f"{task} training provenance mismatch",
        )
        require(
            set(frame.label) <= set(model["training_labels"]), "Unsupported evaluation category"
        )
        pipeline = model["pipeline"]
        require(
            list(pipeline.feature_names_in_) == list(CIC_FEATURES), "Pipeline input order mismatch"
        )
        predicted = pipeline.predict(x)
        require(np.array_equal(predicted, saved[task].to_numpy()), f"{task} predictions differ")
        truth = (
            frame.label
            if task == "multiclass"
            else frame.label.map(lambda label: "BENIGN" if label == "BENIGN" else "ATTACK")
        )
        reports[task] = report_metrics(truth, predicted)
        for key, value in reports[task].items():
            require(
                value == recorded["metrics"][task][key], f"{task} recorded metrics differ: {key}"
            )
        for key, column in (("by_run", "experiment_id"), ("by_scenario", "scenario")):
            calculated = {
                str(k): report_metrics(truth.iloc[g.index], predicted[g.index])
                for k, g in frame.groupby(column, sort=True)
            }
            require(calculated == recorded["metrics"][task][key], f"{task} {key} metrics differ")
        probabilities[task] = probability_report(
            frame, truth, predicted, pipeline.predict_proba(x), pipeline.classes_
        )
        classifier = pipeline.steps[-1][1]
        require(
            len(classifier.feature_importances_) == len(CIC_FEATURES), "Importance schema mismatch"
        )
        importances[task] = dict(zip(CIC_FEATURES, classifier.feature_importances_, strict=True))
    shifts = feature_shifts(training, frame, importances)
    collection = collection_report(manifest["provenance"], frame)
    constants = shifts[(shifts.scope == "overall") & shifts.vm_constant & ~shifts.training_constant]
    report = {
        "format": "kappanet-vm-diagnostics-v1",
        "created": utc_now(),
        "versions": versions(),
        "source_sha256": hashes,
        "verification": "passed",
        "flows": len(frame),
        "quarantined": manifest["quarantined"],
        "always_benign_accuracy": float(frame.label.eq("BENIGN").mean()),
        "metrics": reports,
        "probabilities": probabilities,
        "collection": collection,
        "reference_partition": "train",
        "extractor_equivalence": "not_established",
        "vm_constants_varying_in_training": constants.feature.tolist(),
        "accepted_flows_by_category": frame.label.value_counts().to_dict(),
        "actions": [
            "No scoring, normalization, or journal-label inconsistency was found by this audit. "
            "Preserve these results as the frozen-model baseline.",
            "Obtain matching original CICIDS2017 PCAP/CSV pairs and compare numerical features "
            "before claiming compatibility with the published training measurements.",
            "Collect more independent campaigns, especially categories with few accepted flows. "
            "Use the recorded timing, request and overlap evidence to review scenario fidelity; "
            "operation success alone does not demonstrate exploitation or denial of service.",
            "Review the important shifted features in feature_shift.csv. Differences can reflect "
            "OS, services, workload or extraction semantics; do not rescale inputs to force agreement.",
            "If compatibility and workload checks pass but performance remains poor, plan adapted "
            "models with separate training, validation and untouched test campaigns.",
        ],
        "limitations": [
            "No matching original CICIDS2017 PCAP/CSV reference pairs were supplied; distribution "
            "comparisons do not establish numerical extractor equivalence.",
            "Journal-derived labels describe bounded scenarios, not verified original-tool attacks. "
            "Rechecking the same label algorithm is a consistency check, not independent ground truth.",
            "Flows within one campaign are correlated. Flow counts do not measure independent trials.",
            "Range/IQR differences and forest importance are descriptive, not causal proof of errors. "
            "The one-IQR report filter is an inspection aid, not a statistical significance test.",
            "Models use flow statistics rather than HTTP contents; payload-based attack categories "
            "may overlap benign traffic in these measurements.",
            "No models, labels, feature values or decision thresholds were changed. "
            "Probability summaries are uncalibrated and do not demonstrate an improved operating point.",
        ],
        "command": shlex.join(
            [
                ".venv/bin/python",
                "processing/audit_vm_evaluation.py",
                "--results",
                str(results),
                "--reference",
                str(reference),
                "--output",
                str(output),
            ]
        ),
    }
    for name, path in sources.items():
        require(file_sha256(path) == hashes[name], f"Source changed during audit: {name}")
    output.mkdir(parents=True)
    (output / "diagnostics.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    shifts.to_csv(output / "feature_shift.csv", index=False)
    (output / "report.txt").write_text(render_report(report, shifts))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--reference", type=Path, default=ROOT / "data/cicids_closedset")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = audit(args.results, args.reference, args.output)
    print(f"Audit passed: {report['flows']} flows. Read {args.output / 'report.txt'}")


if __name__ == "__main__":
    main()
