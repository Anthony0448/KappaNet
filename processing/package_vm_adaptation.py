#!/usr/bin/env python3
"""Package a complete two-VM collection for campaign-held-out training in Colab."""

import argparse
import json
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.adaptation_data import verify_bundle, verify_collection
from lab.archive_validation import file_sha256 as digest
from processing.package_mixed_evaluation import FILES

ROOT = Path(__file__).resolve().parents[1]

EXTRA = [
    "lab/adaptation_plan.py",
    "lab/adaptation_data.py",
    "lab/vm_adaptation.py",
    "lab/adaptation_run.py",
]


def package(collection, output):
    collection, output = Path(collection), Path(output)
    if output.exists():
        raise ValueError("Output exists; select a fresh path")
    index = verify_collection(collection)
    sources = {name: ROOT / name for name in [*FILES, *EXTRA]}
    sources["collection.zip"] = collection
    hashes = {name: digest(path) for name, path in sources.items()}
    metadata = {
        "format": "kappanet-adaptation-v1",
        "batch_id": index["batch_id"],
        "files_sha256": hashes,
        "python": "3.13.5",
        "baseline_sha256": {
            t: hashes[f"models/cicids_closedset_{t}/model.joblib"] for t in ("binary", "multiclass")
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".partial")
    try:
        with ZipFile(temporary, "x", ZIP_DEFLATED) as archive:
            for name, path in sources.items():
                archive.write(path, name)
            archive.writestr("bundle.json", json.dumps(metadata, indent=2))
        verify_bundle(temporary)
        temporary.rename(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collection", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "results/vm_adaptation_input.zip")
    args = parser.parse_args()
    package(args.collection, args.output)
    print(f"Upload to Colab: {args.output}")
