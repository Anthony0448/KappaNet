#!/usr/bin/env python3
"""Fit fixed-parameter models using aligned held-out window observations."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd

from lab.common import ROOT, cli_entry, save_json
from lab.learning import evaluate, train


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / "data/processed")
    parser.add_argument("--output", type=Path, default=ROOT / "results/representations")
    parser.add_argument("--task", choices=["binary", "multiclass"], default="multiclass")
    args = parser.parse_args()
    frames = {
        name: pd.read_csv(args.data / f"{name}.csv") for name in ("cic", "temporal", "combined")
    }
    reference = frames["combined"][["observation_id", "experiment_id", "label", "seed"]]
    for frame in frames.values():
        if not frame[reference.columns].equals(reference):
            raise ValueError("Representations contain different observations or labels")
    reports = {}
    shared_split = None
    for name in frames:
        model = args.output / name / "model.joblib"
        meta = train(args.data / f"{name}.csv", model, args.task, 42)
        split = {
            k: meta[k] for k in ("train_experiments", "validation_experiments", "test_experiments")
        }
        if shared_split is not None and split != shared_split:
            raise ValueError("Representation splits differ")
        shared_split = split
        save_json(args.output / "split.json", split)
        report = evaluate(args.data / f"{name}.csv", model, args.output / name)
        reports[name] = {k: report[k] for k in ("accuracy", "macro_f1", "weighted_f1")}
        reports[name]["test_experiments"] = meta["test_experiments"]
    save_json(args.output / "comparison.json", reports)
    pd.DataFrame(reports).transpose().to_csv(args.output / "comparison.csv")


if __name__ == "__main__":
    cli_entry(main)
