#!/usr/bin/env python3
"""Create one self-contained Colab upload from the verified mixed capture."""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.archive_validation import file_sha256, verify_capture, verify_upload

ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = "4c2b15e3c0824d39acb887f55e60d32d"
CAPTURE_SHA256 = "642695e858c408ee797523aa1bddbe802d07cac1f09fdade1288b7a4044713c0"
MODULES = [
    "__init__",
    "archive_validation",
    "cicflowmeter_compatibility",
    "colab_run",
    "common",
    "dataset",
    "extraction",
    "schema",
    "pcap",
    "windows",
    "mixed_io",
    "mixed_scenarios",
    "vm_evaluation",
]
FILES = [
    *(f"lab/{name}.py" for name in MODULES),
    "processing/build_vm_flow_dataset.py",
    "processing/check_cicflowmeter_compatibility.py",
    "ml/evaluate_vm.py",
    "scripts/setup_cicflowmeter.py",
    "scripts/cicflowmeter-pom.xml",
    "scripts/CicFlowMeterProbe.java",
    "pyproject.toml",
    "uv.lock",
    "requirements.txt",
    *(
        f"models/cicids_closedset_{task}/{name}"
        for task in ("binary", "multiclass")
        for name in ("model.joblib", "training.json")
    ),
]


def package(root, output):
    if output.exists():
        raise ValueError("Upload output exists; choose a fresh --output")
    capture = root / f"data/mixed/{CAMPAIGN}.zip"
    if file_sha256(capture) != CAPTURE_SHA256:
        raise ValueError("Capture differs from the verified campaign")
    campaign = verify_capture(capture)
    sources = {name: root / name for name in FILES}
    sources["capture.zip"] = capture
    hashes = {name: file_sha256(path) for name, path in sources.items()}
    metadata = {
        "format": "kappanet-colab-v1",
        "compatibility_suite": "controlled-v1",
        "campaign": CAMPAIGN,
        "capture_sha256": CAPTURE_SHA256,
        "files_sha256": hashes,
        "model_sha256": {
            task: hashes[f"models/cicids_closedset_{task}/model.joblib"]
            for task in ("binary", "multiclass")
        },
        "source_revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True
        ).strip(),
        "source_dirty": bool(
            subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True)
        ),
        "expected_segments": len(campaign["segments"]),
        "python": "3.13.5",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".partial")
    try:
        with ZipFile(temporary, "x", ZIP_DEFLATED) as archive:
            for name, path in sources.items():
                archive.write(path, name)
            archive.writestr("bundle.json", json.dumps(metadata, indent=2) + "\n")
        verify_upload(temporary)
        temporary.rename(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "results/colab_mixed_input.zip")
    args = parser.parse_args()
    package(ROOT, args.output)
    print(f"Upload to Colab: {args.output}")
    print(f"SHA256: {file_sha256(args.output)}")


if __name__ == "__main__":
    main()
