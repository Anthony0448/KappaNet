"""Campaign-held-out supervised binary and multiclass adaptation; no test tuning."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import f1_score
from sklearn.pipeline import Pipeline

from lab.adaptation_plan import PARTITIONS, PLAN_ID
from lab.common import ROOT, digest, save_json, versions
from lab.extraction import CONTRACT
from lab.mixed_scenarios import LABELS
from lab.schema import CIC_FEATURES
from lab.vm_evaluation import META, report_metrics

GRID = [
    dict(max_depth=None, min_samples_leaf=1),
    dict(max_depth=16, min_samples_leaf=2),
    dict(max_depth=24, min_samples_leaf=4),
]


def load_campaigns(paths):
    groups = {p: [] for p in set(PARTITIONS)}
    seen_rows, seen_pcaps, seen_ids, batches, indices = set(), set(), set(), set(), set()
    for path in map(Path, paths):
        manifest = json.loads((path / "manifest.json").read_text())
        if (
            manifest["features"] != list(CIC_FEATURES)
            or digest(path / "flows.csv") != manifest["dataset_sha256"]
        ):
            raise ValueError("Dataset schema/hash mismatch")
        provenance = manifest["provenance"]
        contexts = {json.dumps(r.get("collection"), sort_keys=True) for r in provenance}
        if len(contexts) != 1:
            raise ValueError("Mixed/missing campaign collection context")
        context = json.loads(next(iter(contexts)))
        if not context or context["plan_id"] != PLAN_ID:
            raise ValueError("Historical/development captures cannot become final test data")
        index = context["index"]
        if type(index) is not int or not 0 <= index < len(PARTITIONS) or index in indices:
            raise ValueError("Duplicate/invalid campaign index")
        indices.add(index)
        partition = context["partition"]
        if partition != PARTITIONS[index]:
            raise ValueError("Changed campaign assignment")
        batches.add(context["batch_id"])
        campaigns = {r["campaign"] for r in provenance}
        if len(campaigns) != 1 or campaigns & seen_ids:
            raise ValueError("Reused/mixed campaign")
        seen_ids.update(campaigns)
        for run in provenance:
            if any(run["extraction"].get(k) != v for k, v in CONTRACT.items()):
                raise ValueError("Extractor contract mismatch")
            pcap = run["pcap_sha256"]
            if pcap in seen_pcaps:
                raise ValueError("Capture reused between campaigns")
            seen_pcaps.add(pcap)
        frame = pd.read_csv(path / "flows.csv")
        if set(frame.columns) != set(CIC_FEATURES) | set(META) or frame[META].isna().any().any():
            raise ValueError("Invalid flow columns/metadata")
        if frame.row_id.duplicated().any() or set(frame.row_id) & seen_rows:
            raise ValueError("Row leakage between campaigns")
        seen_rows.update(frame.row_id)
        if not frame.scenario.map(LABELS).eq(frame.label).all():
            raise ValueError("Scenario/label mismatch")
        if set(frame.label) != set(LABELS.values()):
            raise ValueError(
                "Every campaign must have accepted flows for BENIGN and all nine scenarios"
            )
        frame["campaign"] = next(iter(campaigns))
        frame["partition"] = partition
        groups[partition].append(frame)
    if indices != set(range(len(PARTITIONS))) or len(batches) != 1:
        raise ValueError("Require one complete 12-campaign batch")
    result = {key: pd.concat(frames, ignore_index=True) for key, frames in groups.items()}
    for key, frame in result.items():
        minimum = 20 if key == "train" else 10
        if frame.label.value_counts().min() < minimum:
            raise ValueError(
                f"Too few {key} flows: require at least {minimum} per category; recollect"
            )
    return result


def x(frame):
    return (
        frame[list(CIC_FEATURES)]
        .apply(pd.to_numeric, errors="raise")
        .replace([np.inf, -np.inf], np.nan)
    )


def targets(frame, task):
    return (
        frame.label
        if task == "multiclass"
        else frame.label.map(lambda value: "BENIGN" if value == "BENIGN" else "ATTACK")
    )


def score(frame, prediction, task):
    truth = targets(frame, task)
    result = report_metrics(truth, prediction)
    labels = sorted(LABELS.values()) if task == "multiclass" else ["ATTACK", "BENIGN"]
    result["macro_f1"] = float(
        f1_score(truth, prediction, labels=labels, average="macro", zero_division=0)
    )
    result["by_run"] = {
        str(key): report_metrics(truth.iloc[g.index], prediction[g.index])
        for key, g in frame.groupby("campaign")
    }
    return result


def train_and_compare(data, output, baselines=None):
    output = Path(output)
    if output.exists():
        raise ValueError("Training output exists; choose a fresh directory")
    campaigns = {k: set(data[k].campaign) for k in ("train", "validation", "test")}
    if {k: len(v) for k, v in campaigns.items()} != {"train": 6, "validation": 3, "test": 3} or any(
        campaigns[a] & campaigns[b]
        for a, b in (("train", "validation"), ("train", "test"), ("validation", "test"))
    ):
        raise ValueError("Require disjoint 6/3/3 campaign partitions")
    baselines = baselines or {
        t: ROOT / f"models/cicids_closedset_{t}/model.joblib" for t in ("binary", "multiclass")
    }
    baseline_hashes = {key: digest(path) for key, path in baselines.items()}
    output.mkdir(parents=True)
    report = {
        "versions": versions(),
        "baseline_sha256": baseline_hashes,
        "selection": "maximum validation macro-F1; first grid entry wins ties; no threshold tuning",
        "campaign_counts": {k: int(v.campaign.nunique()) for k, v in data.items()},
        "class_counts": {k: v.label.value_counts().to_dict() for k, v in data.items()},
        "validation": {},
        "test": {},
        "selected": {},
        "limitations": [
            "Supervised lab scenarios, not unsupervised anomaly detection or verified original-tool attacks.",
            "Same VM pair and service environment; campaign separation is not deployment independence.",
            "Final test is scored only after validation selection; do not use its scores to tune a rerun.",
        ],
    }
    # Freeze both winners before making any final-test predictions.
    winners, frozen = {}, {}
    for task in ("binary", "multiclass"):
        baseline = joblib.load(baselines[task])
        if baseline["task"] != task or baseline["features"] != list(CIC_FEATURES):
            raise ValueError("Baseline schema/task mismatch")
        frozen[task] = baseline["pipeline"]
        trials = []
        best = None
        for number, parameters in enumerate(GRID):
            pipeline = Pipeline(
                [
                    ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
                    (
                        "classifier",
                        RandomForestClassifier(
                            n_estimators=200,
                            n_jobs=2,
                            class_weight="balanced",
                            random_state=42,
                            **parameters,
                        ),
                    ),
                ]
            )
            pipeline.fit(x(data["train"]), targets(data["train"], task))
            metrics = score(data["validation"], pipeline.predict(x(data["validation"])), task)
            trials.append({"parameters": parameters, "macro_f1": metrics["macro_f1"]})
            if best is None or metrics["macro_f1"] > best[0]:
                best = (metrics["macro_f1"], number, pipeline, parameters)
        winners[task] = best[2]
        report["selected"][task] = {
            "parameters": best[3],
            "validation_macro_f1": best[0],
            "trials": trials,
        }
        folder = output / f"models/{task}"
        folder.mkdir(parents=True)
        bundle = {
            "pipeline": best[2],
            "features": list(CIC_FEATURES),
            "task": task,
            "training_labels": sorted(LABELS.values()),
            "protocol": "vm-campaign-held-out-v1",
            "training_campaigns": sorted(data["train"].campaign.unique()),
            "parameters": best[2].named_steps["classifier"].get_params(),
            "extractor_contract": dict(CONTRACT),
            "training_records": len(data["train"]),
            "training_distribution": data["train"].label.value_counts().to_dict(),
            "versions": versions(),
        }
        joblib.dump(bundle, folder / "model.joblib", compress=1)
        save_json(folder / "training.json", {k: v for k, v in bundle.items() if k != "pipeline"})
    save_json(output / "selection.json", report["selected"])
    for partition in ("validation", "test"):
        frame = data[partition]
        predictions = frame[[*META, "campaign", "partition"]].copy()
        for task in ("binary", "multiclass"):
            for kind, model in (("adapted", winners[task]), ("baseline", frozen[task])):
                name = f"{kind}_{task}"
                prediction = model.predict(x(frame))
                predictions[name] = prediction
                report[partition][name] = score(frame, prediction, task)
        predictions.to_csv(output / f"{partition}_predictions.csv", index=False)
    if baseline_hashes != {key: digest(path) for key, path in baselines.items()}:
        raise ValueError("Baseline changed during adaptation")
    for key, frame in data.items():
        frame.to_csv(output / f"{key}_flows.csv", index=False)
    report["partition_sha256"] = {k: digest(output / f"{k}_flows.csv") for k in data}
    report["model_sha256"] = {t: digest(output / f"models/{t}/model.joblib") for t in winners}
    save_json(output / "comparison.json", report)
    return report
