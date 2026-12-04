"""Inspect richer CICIDS flow CSVs without extracting ZIPs or training models."""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from lab.cicids import clean_label, column_name
from lab.common import ROOT, cli_entry, digest, save_json, utc_now

ALIASES = {
    "timestamp": {"timestamp", "time_stamp"},
    "source_ip": {"source_ip", "src_ip", "srcip"},
    "destination_ip": {"destination_ip", "dst_ip", "dstip"},
    "source_port": {"source_port", "src_port", "srcport"},
    "destination_port": {"destination_port", "dst_port", "dstport"},
    "protocol": {"protocol"},
    "label": {"label"},
}


def inspect_csv(source, name: str, timestamp_format: str | None = None) -> dict:
    reader = csv.reader(source)
    original = next(reader, [])
    normalized = [column_name(c) for c in original]
    indices = {}
    ambiguous = []
    for field, aliases in ALIASES.items():
        matches = [i for i, col in enumerate(normalized) if col in aliases]
        if len(matches) == 1:
            indices[field] = matches[0]
        elif len(matches) > 1:
            ambiguous.append(field)
    missing = sorted(set(ALIASES) - set(indices))
    report = dict(
        source=name,
        columns=original,
        missing_metadata=missing,
        ambiguous_metadata=ambiguous,
        metadata_present=not missing and not ambiguous,
    )
    if not report["metadata_present"]:
        report["status"] = "incompatible_feature_only_or_invalid_schema"
        return report
    labels, issues = Counter(), Counter()
    timestamps, first, last = [], None, None
    rows = valid = 0
    for row in reader:
        rows += 1
        if len(row) != len(original):
            issues["malformed_row"] += 1
            continue
        values = {key: row[index].strip() for key, index in indices.items()}
        bad = False
        for field in ALIASES:
            if not values[field]:
                issues[f"missing_{field}"] += 1
                bad = True
        if values["label"]:
            labels[clean_label(values["label"])] += 1
        if bad:
            continue
        try:
            for field in ("source_ip", "destination_ip"):
                ipaddress.ip_address(values[field])
            for field in ("source_port", "destination_port", "protocol"):
                value = int(values[field])
                if not 0 <= value <= (255 if field == "protocol" else 65535):
                    raise ValueError("Out of range")
        except ValueError:
            issues["invalid_endpoint_or_protocol"] += 1
            continue
        if values["timestamp"] not in timestamps and len(timestamps) < 5:
            timestamps.append(values["timestamp"])
        if timestamp_format:
            try:
                stamp = datetime.strptime(values["timestamp"], timestamp_format)
            except ValueError:
                issues["invalid_timestamp"] += 1
                continue
            first = stamp if first is None else min(first, stamp)
            last = stamp if last is None else max(last, stamp)
        valid += 1
    report.update(
        rows=rows,
        valid_metadata_rows=valid,
        label_counts=dict(labels),
        issues=dict(issues),
        timestamp_samples=timestamps,
        timestamp_format=timestamp_format,
        timestamps_validated=bool(timestamp_format),
        first_timestamp=first.isoformat() if first else None,
        last_timestamp=last.isoformat() if last else None,
    )
    report["status"] = (
        "empty"
        if rows == 0
        else "invalid_metadata"
        if issues
        else "timestamp_format_required"
        if not timestamp_format
        else "metadata_validated"
    )
    return report


def inspect(
    input_path: Path, timestamp_format: str | None = None, encoding: str = "utf-8-sig"
) -> dict:
    reports, artifacts = [], []
    if input_path.is_file() and input_path.suffix.lower() == ".zip":
        artifacts.append(dict(path=str(input_path), sha256=digest(input_path)))
        with ZipFile(input_path) as archive:
            for member in archive.infolist():
                if member.is_dir() or not member.filename.lower().endswith(".csv"):
                    continue
                # Stream through existing archive APIs: never extract an archive path.
                with archive.open(member) as raw, io.TextIOWrapper(raw, encoding=encoding) as text:
                    report = inspect_csv(text, member.filename, timestamp_format)
                    # If a schema is incompatible, consume the rest to verify the member CRC.
                    for _ in text:
                        pass
                report["zip_crc32"] = f"{member.CRC:08x}"
                reports.append(report)
    else:
        paths = sorted(input_path.rglob("*.csv")) if input_path.is_dir() else [input_path]
        for path in paths:
            artifacts.append(dict(path=str(path), sha256=digest(path)))
            with path.open(encoding=encoding, newline="") as source:
                reports.append(inspect_csv(source, str(path), timestamp_format))
    if not reports:
        raise ValueError("No CSV members or input files found")
    return dict(
        created=utc_now(),
        artifacts=artifacts,
        files=reports,
        all_metadata_validated=all(r["status"] == "metadata_validated" for r in reports),
        limitations=[
            "Metadata availability does not prove independent sessions or capture runs.",
            "Timestamp format/timezone and connection grouping require verification.",
            "No train/test split, model fitting or performance claim is made by this audit.",
        ],
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "data/prep/GeneratedLabelledFlows.zip")
    parser.add_argument("--output", type=Path, default=ROOT / "data/reports/cicids_metadata.json")
    parser.add_argument(
        "--timestamp-format", help="Explicit datetime.strptime format; never guessed"
    )
    parser.add_argument("--encoding", default="utf-8-sig")
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("Audit output exists; choose a fresh --output")
    if args.output.resolve() == args.input.resolve():
        raise ValueError("Output cannot replace input")
    try:
        report = inspect(args.input, args.timestamp_format, args.encoding)
    except (UnicodeError, BadZipFile, csv.Error) as error:
        raise ValueError(f"Cannot inspect CSV/ZIP: {error}") from error
    save_json(args.output, report)
    summary = [
        {
            key: item[key]
            for key in ("source", "status", "missing_metadata", "rows", "timestamp_samples")
            if key in item
        }
        for item in report["files"]
    ]
    print(json.dumps({"output": str(args.output), "files": summary}, indent=2))
    if not report["all_metadata_validated"]:
        raise ValueError(f"Metadata not ready for grouped splitting; inspect {args.output}")


if __name__ == "__main__":
    cli_entry(main)
