import argparse
import csv
import json
import math
import os
import warnings
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from multiprocessing import get_context
from pathlib import Path

import pandas as pd


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def sample_value(value):
    """keep sample values valid for JSON"""
    if pd.isna(value):
        return None
    if hasattr(value, "item"):
        value = value.item()
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def inspect_file(path, chunk_size=100_000, sample_limit=3):
    # Read the header ourselves: pandas otherwise silently renames duplicates.
    with path.open(newline="", encoding="utf-8-sig") as source:
        headers = next(csv.reader(source), [])
    if not headers:
        raise ValueError("CSV has no header")

    names = [name.strip() for name in headers]
    label_indices = [
        index for index, name in enumerate(names) if name.casefold() == "label"
    ]
    if len(label_indices) != 1:
        raise ValueError("expected exactly one Label column")
    label_index = label_indices[0]
    columns = [
        {
            "index": index,
            "original_name": original,
            "name": name,
            "role": "label" if index == label_index else "measurement",
            "observed_dtypes": set(),
            "missing": 0,
            "numeric_infinities": 0,
        }
        for index, (original, name) in enumerate(zip(headers, names))
    ]
    labels = Counter()
    missing_labels = 0
    row_count = 0
    samples = {"benign": [], "non_benign": []}

    # Integer column names preserve duplicate headers and their positions.
    # Read labels as strings, regardless of chunk contents.
    chunks = pd.read_csv(
        path,
        encoding="utf-8-sig",
        header=0,
        names=list(range(len(headers))),
        dtype={label_index: "string"},
        chunksize=chunk_size,
        index_col=False,
        on_bad_lines="error",
    )
    with warnings.catch_warnings(), chunks:
        warnings.simplefilter("error", pd.errors.ParserWarning)
        for chunk in chunks:
            row_count += len(chunk)
            normalized_labels = chunk[label_index].str.strip().replace("", pd.NA)
            labels.update(normalized_labels.dropna().tolist())
            missing_labels += int(normalized_labels.isna().sum())

            for index, column in enumerate(columns):
                series = normalized_labels if index == label_index else chunk[index]
                column["observed_dtypes"].add(str(series.dtype))
                column["missing"] += int(series.isna().sum())
                if index != label_index:
                    numeric = pd.to_numeric(series, errors="coerce")
                    column["numeric_infinities"] += int(
                        numeric.isin([float("inf"), float("-inf")]).sum()
                    )

            # stop selecting samples once each group is full
            for kind in samples:
                remaining = sample_limit - len(samples[kind])
                if remaining <= 0:
                    continue
                mask = normalized_labels.str.casefold().eq("benign")
                if kind == "non_benign":
                    mask = ~mask
                indices = chunk.index[mask.fillna(False)][:remaining]
                for row_index, row in chunk.loc[indices].iterrows():
                    samples[kind].append(
                        {
                            "label": str(normalized_labels.loc[row_index]),
                            "values": [
                                sample_value(row.iloc[index])
                                for index in range(len(headers))
                                if index != label_index
                            ],
                        }
                    )

    for column in columns:
        column["observed_dtypes"] = sorted(column["observed_dtypes"])

    return {
        "path": str(path),
        "row_count": row_count,
        "columns": columns,
        "duplicate_original_headers": [
            name for name, count in Counter(headers).items() if count > 1
        ],
        "duplicate_normalized_headers": [
            name for name, count in Counter(names).items() if count > 1
        ],
        "label_counts": dict(sorted(labels.items())),
        "missing_label_count": missing_labels,
        "sample_columns": [
            name for index, name in enumerate(names) if index != label_index
        ],
        "samples": samples,
    }


def inspect_result(path, chunk_size, sample_limit):
    """inspect one file, returning errors so other files can continue"""

    try:
        return inspect_file(path, chunk_size, sample_limit)
    except (OSError, ValueError, pd.errors.ParserWarning) as error:
        return {"path": str(path), "error": str(error)}


def inspect_dataset(directory, chunk_size=100_000, sample_limit=3, workers=4):
    """inspect files in separate processes, keeping results in file order"""

    if workers < 1:
        raise ValueError("workers must be at least 1")
    if not directory.is_dir():
        raise ValueError(f"dataset directory does not exist: {directory}")
    paths = sorted(
        path
        for path in directory.rglob("*")
        if path.is_file() and path.suffix.lower() == ".csv"
    )
    if not paths:
        raise ValueError(f"no CSV files found in {directory}")

    report = {
        "sample_convention": "BENIGN (case-insensitive) vs other non-missing labels; values follow sample_columns",
        "dtype_note": "Dtypes are inferred per chunk; multiple types may reflect missing values or mixed data.",
        "files": [],
        "warnings": [],
        "errors": [],
    }
    scan = partial(inspect_result, chunk_size=chunk_size, sample_limit=sample_limit)
    workers = min(workers, len(paths), os.cpu_count() or 1)
    if workers == 1:
        results = map(scan, paths)
    else:
        with ProcessPoolExecutor(
            max_workers=workers, mp_context=get_context("spawn")
        ) as pool:
            results = list(pool.map(scan, paths))

    reference_names = None
    reference_path = None
    for result in results:
        if "error" in result:
            report["errors"].append(result)
            continue
        report["files"].append(result)
        path = result["path"]
        names = [column["name"] for column in result["columns"]]
        if reference_names is None:
            reference_names, reference_path = names, str(path)
        elif names != reference_names:
            report["warnings"].append(
                f"Column names or order differ: {path} versus {reference_path}"
            )
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="inspect intrusion dataset CSVs")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--chunk-size", type=positive_int, default=100_000)
    parser.add_argument("--samples", type=positive_int, default=3)
    parser.add_argument("--workers", type=positive_int, default=4)
    parser.add_argument("--output", type=Path, help="also save the report as a .json file")
    args = parser.parse_args(argv)

    if args.output and args.output.suffix.lower() != ".json":
        parser.error(
            "--output must have a .json extension; source CSVs are never overwritten"
        )
    try:
        report = inspect_dataset(args.directory, args.chunk_size, args.samples, args.workers)
        rendered = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print(rendered)
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
