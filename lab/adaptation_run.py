"""Native extraction and supervised adaptation from a complete VM collection bundle."""

import argparse
import importlib.metadata
import json
import os
import platform
import sys
import traceback
from pathlib import Path

from lab.adaptation_data import verify_bundle, verify_collection
from lab.archive_validation import safe_extract
from lab.colab_run import export_results, present_results, run_logged
from lab.common import ROOT, digest, save_json
from lab.vm_adaptation import load_campaigns, train_and_compare


def execute(bundle, output):
    if output.exists() or output.with_suffix(".zip").exists():
        raise ValueError("Output exists; choose a fresh workspace")
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise ValueError("Native extraction needs Linux x86_64")
    metadata = verify_bundle(bundle)
    for task in ("binary", "multiclass"):
        path = ROOT / f"models/cicids_closedset_{task}/model.joblib"
        if digest(path) != metadata["baseline_sha256"][task]:
            raise ValueError("Baseline hash mismatch")
        training = json.loads(path.with_name("training.json").read_text())
        if platform.python_version() != training["versions"]["python"]:
            raise ValueError("Python differs from baseline environment")
        for name in ("numpy", "pandas", "scikit-learn", "joblib"):
            if importlib.metadata.version(name) != training["versions"][name]:
                raise ValueError(f"Baseline environment mismatch: {name}")
    index = verify_collection(ROOT / "collection.zip")
    output.mkdir(parents=True)
    (output / "logs").mkdir()
    try:
        collection = safe_extract(ROOT / "collection.zip", output / "campaign")
        java = ROOT / "runtime/cicflowmeter"
        os.environ["CICFLOWMETER_HOME"] = str(java)
        run_logged([sys.executable, "scripts/setup_cicflowmeter.py"], output / "logs/java.log")
        run_logged(
            [
                sys.executable,
                "processing/check_cicflowmeter_compatibility.py",
                "--output",
                str(output / "compatibility"),
            ],
            output / "logs/compatibility.log",
        )
        datasets = []
        for row in sorted(index["campaigns"], key=lambda r: r["index"]):
            number = row["index"]
            campaign = safe_extract(collection / row["path"], collection / f"unpacked-{number}")
            target = output / f"datasets/{number:02}"
            print(f"Extracting campaign {number + 1}/12 ({row['partition']})", flush=True)
            run_logged(
                [
                    sys.executable,
                    "processing/build_vm_flow_dataset.py",
                    "--campaign",
                    str(campaign),
                    "--output",
                    str(target),
                ],
                output / f"logs/campaign-{number}.log",
            )
            datasets.append(target)
        report = train_and_compare(load_campaigns(datasets), output / "adaptation")
        summary = {
            "batch_id": index["batch_id"],
            "campaign_counts": report["campaign_counts"],
            "validation": {k: v["macro_f1"] for k, v in report["validation"].items()},
            "test": {k: v["macro_f1"] for k, v in report["test"].items()},
            "interpretation": "Supervised lab adaptation; final test was not used to select models.",
        }
        (output / "evaluation").mkdir()
        present_results({"metrics": report["test"]}, summary, output)
        for task, expected in metadata["baseline_sha256"].items():
            if digest(ROOT / f"models/cicids_closedset_{task}/model.joblib") != expected:
                raise ValueError("Baseline changed")
        save_json(output / "input_bundle.json", metadata)
        save_json(output / "run_status.json", {"status": "complete"})
        print(json.dumps(summary, indent=2), flush=True)
    except Exception as error:
        (output / "traceback.txt").write_text(traceback.format_exc())
        save_json(output / "run_status.json", {"status": "failed", "error": str(error)})
        export_results(output)
        raise
    return export_results(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    execute(args.bundle.resolve(), args.output.resolve())
