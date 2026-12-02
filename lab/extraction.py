"""Adapter for hieulw/cicflowmeter 0.4.0; raw feature values remain unchanged."""

from __future__ import annotations

import argparse
import csv
import importlib.metadata
import os
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd

from lab.common import ROOT, cli_entry, digest, save_json, utc_now
from lab.pcap import validate_pcap
from lab.schema import MEASUREMENTS

EXTRACTOR_VERSION = "0.4.0"
REQUIRED = {"src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp", "flow_duration"}
IDENTIFIERS = REQUIRED - {"flow_duration"}


def read_features(path: Path) -> pd.DataFrame:
    with path.open(newline="", encoding="utf-8-sig") as source:
        headers = next(csv.reader(source), [])
    normalized = [h.strip().lower().replace(" ", "_") for h in headers]
    if not headers or len(normalized) != len(set(normalized)):
        raise ValueError("Empty or duplicate normalized feature headers")
    if not REQUIRED <= set(normalized):
        raise ValueError(f"Unsupported extractor schema: missing {REQUIRED - set(normalized)}")
    if not set(normalized) <= MEASUREMENTS | IDENTIFIERS:
        raise ValueError("Unrecognized measurements or identifying columns in extractor output")
    frame = pd.read_csv(path, encoding="utf-8-sig")
    frame.columns = normalized
    if frame.empty:
        raise ValueError("Extractor produced no flows")
    numeric = frame.drop(columns=list(IDENTIFIERS)).apply(pd.to_numeric, errors="raise")
    duration = numeric["flow_duration"]
    if (
        duration.isna().any()
        or (duration < 0).any()
        or not duration.map(lambda x: x < float("inf")).all()
    ):
        raise ValueError("Invalid flow duration")
    return frame


def extract_one(path: Path, output: Path) -> Path:
    if importlib.metadata.version("cicflowmeter") != EXTRACTOR_VERSION:
        raise ValueError(f"Install cicflowmeter=={EXTRACTOR_VERSION}")
    validation = validate_pcap(path)
    output.mkdir(parents=True, exist_ok=True)
    destination = output / f"{path.stem}.csv"
    sidecar = output / f"{path.stem}.extraction.json"
    if destination.exists() or sidecar.exists():
        raise ValueError(f"Output already exists: {destination}; use a fresh output directory")
    temporary = destination.with_suffix(".csv.partial")
    env = dict(os.environ, TZ="UTC")
    started = time.monotonic()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "cicflowmeter.sniffer",
            "-f",
            str(path.resolve()),
            "-c",
            str(temporary.resolve()),
        ],
        text=True,
        capture_output=True,
        timeout=180,
        env=env,
        check=True,
    )
    frame = read_features(temporary)
    # Reject output inconsistent with the documented seconds-based adapter contract.
    timestamps = pd.to_datetime(
        frame["timestamp"], format="%Y-%m-%d %H:%M:%S", utc=True, errors="raise"
    )
    if timestamps.isna().any():
        raise ValueError("Missing flow timestamps")
    temporary.replace(destination)
    save_json(
        sidecar,
        {
            "implementation": "hieulw/cicflowmeter",
            "version": EXTRACTOR_VERSION,
            "timestamp_timezone": "UTC",
            "timestamp_precision_seconds": 1,
            "duration_unit": "seconds",
            "ip_field_semantics": "swapped_ips_relative_to_ports",
            "known_quirks": [
                "IP fields reversed relative to port fields",
                "Initial flow packet counted twice by upstream 0.4.0",
            ],
            "input": path.name,
            "pcap": validation,
            "output_sha256": digest(destination),
            "created": utc_now(),
            "elapsed_seconds": time.monotonic() - started,
            "flow_count": len(frame),
            "columns": list(frame.columns),
            "stdout": result.stdout,
            "stderr": result.stderr,
        },
    )
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "data/pcaps")
    parser.add_argument("--output", type=Path, default=ROOT / "data/features")
    args = parser.parse_args()
    files = sorted(args.input.glob("*.pcap")) if args.input.is_dir() else [args.input]
    if not files:
        raise ValueError("No PCAP files found")
    errors = {}
    for path in files:
        try:
            extract_one(path, args.output)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            errors[str(path)] = str(error)
    if errors:
        save_json(args.output / "extraction_errors.json", errors)
        raise ValueError(f"{len(errors)} capture(s) failed; inspect extraction_errors.json")


if __name__ == "__main__":
    cli_entry(main)
