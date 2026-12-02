import joblib
import numpy as np
import pandas as pd
import pytest

from lab.dataset import validate_dataset
from lab.learning import evaluate, experiment_split, metrics, numerical, train


def test_experiment_holdout(toy_dataset):
    frame, features = validate_dataset(toy_dataset)
    training, test = experiment_split(frame, 42)
    assert not set(training) & set(test)
    assert len(test) == 3
    assert set(frame[frame.experiment_id.isin(test)].label) == set(frame.label)
    assert experiment_split(frame, 42) == (training, test)


def test_too_few_experiments(toy_dataset):
    frame, _ = validate_dataset(toy_dataset)
    with pytest.raises(ValueError, match="three independent"):
        experiment_split(frame[frame.experiment_id.str.endswith("_0")], 42)


def test_preprocessing():
    frame = pd.DataFrame({"a": [1, np.inf, -np.inf, np.nan]})
    assert numerical(frame, ["a"]).a.isna().sum() == 3


def test_identifier_leakage_rejected(toy_dataset):
    frame = pd.read_csv(toy_dataset)
    frame["src_port"] = 41000
    frame.to_csv(toy_dataset, index=False)
    with pytest.raises(ValueError, match="leakage"):
        validate_dataset(toy_dataset)


def test_metrics():
    report = metrics(
        ["BENIGN", "BENIGN", "ATTACK", "ATTACK"],
        ["BENIGN", "ATTACK", "ATTACK", "ATTACK"],
        ["ATTACK", "BENIGN"],
    )
    assert report["accuracy"] == 0.75
    assert report["false_positive_rate"] == 0.5


@pytest.mark.parametrize("task", ["binary", "multiclass"])
def test_training_persistence_evaluation(toy_dataset, tmp_path, task):
    model = tmp_path / "model.joblib"
    metadata = train(toy_dataset, model, task, 42)
    loaded = joblib.load(model)
    assert loaded["features"] == ["flow_duration", "tot_fwd_pkts"]
    assert metadata["training_seconds"] > 0
    frame = pd.read_csv(toy_dataset)
    test = frame[frame.experiment_id.isin(metadata["test_experiments"])]
    assert len(loaded["pipeline"].predict(numerical(test, loaded["features"]))) == len(test)
    output = tmp_path / "results"
    report = evaluate(toy_dataset, model, output)
    assert report["test_flows"] == 15
    assert (output / "confusion_matrix.png").stat().st_size > 100
    assert (output / "metrics.json").exists()
    # Changed data must never silently invalidate the holdout.
    toy_dataset.write_text(toy_dataset.read_text() + "\n")
    with pytest.raises(ValueError, match="mismatch"):
        evaluate(toy_dataset, model, output)


def test_imputation_fitted_on_training_only(toy_dataset, tmp_path):
    model = tmp_path / "model.joblib"
    meta = train(toy_dataset, model, "binary", 42)
    frame = pd.read_csv(toy_dataset)
    expected = frame[frame.experiment_id.isin(meta["train_experiments"])].flow_duration.median()
    assert joblib.load(model)["pipeline"]["imputer"].statistics_[0] == expected


def test_predict_cli(toy_dataset, tmp_path, monkeypatch):
    import sys

    from lab.learning import predict_main

    model = tmp_path / "predict.joblib"
    train(toy_dataset, model, "binary", 42)
    output = tmp_path / "predictions.csv"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "predict",
            "--model-file",
            str(model),
            "--input",
            str(toy_dataset),
            "--output",
            str(output),
        ],
    )
    predict_main()
    assert set(pd.read_csv(output).prediction) <= {"ATTACK", "BENIGN"}
