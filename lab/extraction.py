"""Offline extraction with the original ahlashkari/CICFlowMeter Java CLI."""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import pandas as pd

from lab.common import ROOT, cli_entry, digest, save_json, utc_now
from lab.pcap import validate_pcap
from lab.schema import CIC_FEATURES, MEASUREMENTS, cic_column

IMPLEMENTATION = "ahlashkari/CICFlowMeter"
EXTRACTOR_VERSION = "98a5ebad0df579cc8b43eedd3421b3ae87699901"
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"
IDENTIFIER_ALIASES = {
    "source_ip": "src_ip",
    "destination_ip": "dst_ip",
    "source_port": "src_port",
    "destination_port": "dst_port",
}
IDENTIFIERS = {"src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp"}
CONTRACT = {
    "implementation": IMPLEMENTATION,
    "version": EXTRACTOR_VERSION,
    "timestamp_timezone": "UTC",
    "timestamp_precision_seconds": 1,
    "duration_unit": "microseconds",
    "ip_field_semantics": "paired_with_ports",
}


def read_features(path: Path) -> pd.DataFrame:
    """Require all model fields; rename headers without changing numerical values.

    Discard upstream's placeholder Label. extract_one archives the raw Java CSV.
    """
    with path.open(newline="", encoding="utf-8-sig") as source:
        headers = next(csv.reader(source), [])
    normalized = [IDENTIFIER_ALIASES.get(cic_column(h), cic_column(h)) for h in headers]
    if not headers or len(normalized) != len(set(normalized)):
        raise ValueError("Empty or duplicate normalized feature headers")
    required = MEASUREMENTS | IDENTIFIERS
    if not required <= set(normalized):
        raise ValueError(f"Unsupported Java extractor schema: missing {required - set(normalized)}")
    if not set(normalized) <= required | {"flow_id", "label"}:
        raise ValueError("Unrecognized measurements or identifying columns in extractor output")
    frame = pd.read_csv(path, encoding="utf-8-sig", on_bad_lines="error", index_col=False)
    frame.columns = normalized
    if frame.empty:
        raise ValueError("Extractor produced no flows")
    frame = frame.drop(columns=["flow_id", "label"], errors="ignore")
    frame[list(CIC_FEATURES)] = frame[list(CIC_FEATURES)].apply(pd.to_numeric, errors="raise")
    duration = frame["flow_duration"]
    if duration.isna().any() or (duration < 0).any() or not (duration < float("inf")).all():
        raise ValueError("Invalid flow duration")
    timestamps = pd.to_datetime(frame["timestamp"], format=TIMESTAMP_FORMAT, utc=True)
    if timestamps.isna().any():
        raise ValueError("Missing flow timestamps")
    return frame[[*sorted(IDENTIFIERS), *CIC_FEATURES]]


def extractor_command() -> tuple[list[str], dict]:
    home = Path(os.environ.get("CICFLOWMETER_HOME", ROOT / "runtime/cicflowmeter")).resolve()
    try:
        installation = json.loads((home / "installation.json").read_text())
    except FileNotFoundError as error:
        raise ValueError(
            "Original Java CICFlowMeter is not built; see docs/cicflowmeter.md"
        ) from error
    if any(installation.get(k) != CONTRACT[k] for k in ("implementation", "version")):
        raise ValueError("Unsupported CICFlowMeter installation; rebuild the pinned Java source")
    artifacts = installation.get("artifacts", {})
    if not artifacts or "classes.jar" not in artifacts or "libjnetpcap.so" not in artifacts:
        raise ValueError("Incomplete Java CICFlowMeter installation")
    for name, expected in artifacts.items():
        if Path(name).name != name or digest(home / name) != expected:
            raise ValueError("CICFlowMeter installation artifact hash mismatch")
    command = [
        os.environ.get("CICFLOWMETER_JAVA", "java"),
        "-Djava.awt.headless=true",
        "-Duser.timezone=UTC",
        "-Duser.language=en",
        "-Duser.country=US",
        f"-Djava.library.path={home}",
        "-cp",
        str(home / "*"),
        "cic.cs.unb.ca.ifm.Cmd",
    ]
    return command, installation


def extract_one(path: Path, output: Path) -> Path:
    command, installation = extractor_command()
    validation = validate_pcap(path)
    output.mkdir(parents=True, exist_ok=True)
    destination = output / f"{path.stem}.csv"
    sidecar = output / f"{path.stem}.extraction.json"
    raw = output / "raw" / f"{path.name}_Flow.csv"
    stdout_log = output / f"{path.stem}.java.stdout.log"
    stderr_log = output / f"{path.stem}.java.stderr.log"
    if any(p.exists() for p in (destination, sidecar, raw, stdout_log, stderr_log)):
        raise ValueError(f"Output already exists: {destination}; use a fresh output directory")

    def retain_logs(stdout, stderr):
        for target, value in ((stdout_log, stdout), (stderr_log, stderr)):
            # TimeoutExpired can expose bytes even when text=True was requested.
            target.write_text(
                value.decode(errors="replace") if isinstance(value, bytes) else value or ""
            )

    started = time.monotonic()
    # Upstream deletes existing outputs; isolate each invocation in a fresh directory.
    with tempfile.TemporaryDirectory(prefix="java-cfm-", dir=output) as staging:
        try:
            result = subprocess.run(
                [*command, str(path.resolve()), str(Path(staging).resolve())],
                cwd=staging,
                text=True,
                capture_output=True,
                timeout=180,
                env=dict(os.environ, TZ="UTC"),
                check=True,
            )
        except subprocess.SubprocessError as error:
            retain_logs(getattr(error, "stdout", None), getattr(error, "stderr", None))
            raise
        retain_logs(result.stdout, result.stderr)
        generated = Path(staging) / f"{path.name}_Flow.csv"
        if not generated.is_file():
            raise ValueError(f"Java CICFlowMeter produced no CSV: {result.stderr[-2000:]}")
        raw.parent.mkdir(parents=True, exist_ok=True)
        generated.replace(raw)
        frame = read_features(raw)
        temporary = Path(staging) / "normalized.csv"
        frame.to_csv(temporary, index=False)
        temporary.replace(destination)
    save_json(
        sidecar,
        {
            **CONTRACT,
            "flow_timeout_microseconds": 120000000,
            "activity_timeout_microseconds": 5000000,
            "installation": installation,
            "input": path.name,
            "pcap": validation,
            "raw_output": str(raw.relative_to(output)),
            "raw_output_sha256": digest(raw),
            "output_sha256": digest(destination),
            "created": utc_now(),
            "elapsed_seconds": time.monotonic() - started,
            "flow_count": len(frame),
            "columns": list(frame.columns),
            "stdout": result.stdout,
            "stderr": result.stderr,
            "stdout_log": stdout_log.name,
            "stderr_log": stderr_log.name,
            "compatibility": "Header mapping only; CICIDS2017 numerical parity is not certified",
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
