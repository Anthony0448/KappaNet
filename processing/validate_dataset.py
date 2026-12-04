#!/usr/bin/env python3
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import ROOT, cli_entry
from lab.dataset import validate_dataset


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "data/processed/combined.csv")
    args = parser.parse_args()
    frame, features = validate_dataset(args.input, args.input.with_suffix(".schema.json"))
    print(f"Validated {len(frame)} flows, {len(features)} measurements")


if __name__ == "__main__":
    cli_entry(main)
