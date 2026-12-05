"""Replay archived binary predictions and export frozen attack scores."""

import argparse
import hashlib
import json
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.metrics import average_precision_score, roc_auc_score


def score(archive, model_dir, output):
    model = model_dir / "model.joblib"
    training_path = model_dir / "training.json"
    with ZipFile(archive) as results:
        summary = json.loads(results.read("summary.json"))
        inputs = json.loads(results.read("input_bundle.json"))
        manifest = json.loads(results.read("dataset/manifest.json"))
        flow_data = results.read("dataset/flows.csv")
        saved = pd.read_csv(results.open("evaluation/predictions.csv"), dtype={"row_id": str})

    model_hash = hashlib.sha256(model.read_bytes()).hexdigest()
    if model_hash != summary["models_sha256"]["binary"]:
        raise ValueError("The binary model hash differs from the original evaluation")
    training_data = training_path.read_bytes()
    if hashlib.sha256(training_data).hexdigest() != inputs["files_sha256"][
        "models/cicids_closedset_binary/training.json"
    ]:
        raise ValueError("The training manifest hash differs from the original evaluation")
    dataset_hash = hashlib.sha256(flow_data).hexdigest()
    if dataset_hash != manifest["dataset_sha256"]:
        raise ValueError("The flow CSV does not match its dataset manifest")

    training = json.loads(training_data)
    expected_version = training["versions"]["scikit-learn"]
    if sklearn.__version__ != expected_version:
        raise ValueError(f"Use scikit-learn {expected_version}, found {sklearn.__version__}")
    features = training["features"]
    if len(set(features)) != 76 or features != manifest["features"]:
        raise ValueError("The ordered feature schemas differ")
    # Load only the original trusted model artifact.
    bundle = joblib.load(model)
    if bundle["task"] != "binary" or list(bundle["features"]) != features:
        raise ValueError("The bundle must match the binary training manifest")

    flows = pd.read_csv(BytesIO(flow_data), dtype={"row_id": str})
    if len(flows) != summary["accepted_flows"] or len(saved) != len(flows):
        raise ValueError("The flow and prediction counts must match the original evaluation")
    replay = flows[["row_id", "experiment_id", "label"]].merge(
        saved[["row_id", "label", "binary"]], on="row_id", how="left",
        validate="one_to_one", suffixes=("", "_saved"),
    )
    values = flows[features].apply(pd.to_numeric, errors="raise").replace(
        [np.inf, -np.inf], np.nan,
    )
    pipeline = bundle["pipeline"]
    predicted = pipeline.predict(values)
    if not replay["label"].eq(replay["label_saved"]).all() or not replay["binary"].eq(
        predicted
    ).all():
        raise ValueError("Replay did not reproduce the saved labels and binary predictions")

    attack_index = list(pipeline.classes_).index("ATTACK")
    attack_scores = pipeline.predict_proba(values)[:, attack_index]
    truth = replay["label"].ne("BENIGN")
    stats = {
        "flows": len(replay),
        "attack_flows": int(truth.sum()),
        "hard_predictions_matched": len(replay),
        "attack_prevalence": float(truth.mean()),
        "average_precision": float(average_precision_score(truth, attack_scores)),
        "roc_auc": float(roc_auc_score(truth, attack_scores)),
        "model_sha256": model_hash,
        "dataset_sha256": dataset_hash,
    }
    output.mkdir(parents=True)
    replay[["row_id", "experiment_id", "label", "binary"]].assign(
        attack_score=attack_scores,
    ).to_csv(output / "attack_scores.csv", index=False)
    report = json.dumps(stats, indent=2)
    (output / "metrics.json").write_text(report + "\n", encoding="utf-8")
    print(report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Original results.zip")
    parser.add_argument("model_dir", type=Path, help="Trusted binary model and training manifest")
    parser.add_argument("output", type=Path, help="A new output directory")
    args = parser.parse_args()
    score(args.archive, args.model_dir, args.output)
