"""Offline native extraction, frozen scoring, and export for an unpacked Colab input."""

import argparse
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import traceback
from collections import Counter
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from lab.archive_validation import file_sha256, safe_extract, verify_capture, verify_upload
from lab.common import ROOT, save_json
from lab.mixed_io import load_runs
from lab.mixed_scenarios import LABELS


def run_logged(command, log, cwd=ROOT):
    result = subprocess.run(
        command, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    log.write_text(result.stdout)
    if result.returncode:
        raise RuntimeError(f"Command failed; inspect {log}:\n{result.stdout[-6000:]}")


def charts(report, output):
    # Colab exports a notebook backend that is absent from the isolated interpreter.
    # Matplotlib reads this DURING import, before matplotlib.use() can run.
    os.environ["MPLBACKEND"] = "Agg"
    import pandas as pd

    for task, metrics in report["metrics"].items():
        pd.DataFrame(metrics["per_class"]).T.to_csv(
            output / f"{task}_per_class.csv", index_label="category"
        )
        rows = []
        for run, values in metrics["by_run"].items():
            for category, scores in values["per_class"].items():
                rows.append({"segment": run, "category": category, **scores})
        pd.DataFrame(rows).to_csv(output / f"{task}_by_segment.csv", index=False)

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    for task, metrics in report["metrics"].items():
        matrix = metrics["confusion_matrix"]
        labels = metrics["classes"]
        fig, ax = plt.subplots(figsize=(max(6, len(labels) * 0.85), max(5, len(labels) * 0.7)))
        im = ax.imshow(matrix, cmap="Blues")
        ax.set_xticks(range(len(labels)), labels, rotation=55, ha="right")
        ax.set_yticks(range(len(labels)), labels)
        ax.set(
            xlabel="Predicted category",
            ylabel="Ground truth",
            title=f"{task.title()} — accepted flow counts",
        )
        for i, row in enumerate(matrix):
            for j, value in enumerate(row):
                ax.text(
                    j,
                    i,
                    str(value),
                    ha="center",
                    va="center",
                    color="white" if value > max(map(max, matrix)) / 2 else "black",
                    fontsize=8,
                )
        fig.colorbar(im, ax=ax)
        fig.tight_layout()
        fig.savefig(output / f"{task}_confusion.png", dpi=160)
        plt.close(fig)


def present_results(report, summary, output):
    """A failed optional plot must not discard a completed numerical evaluation."""
    try:
        charts(report, output / "evaluation")
    except Exception as error:
        log = output / "logs/plots.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(traceback.format_exc())
        summary["plot_status"] = "unavailable"
        summary["plot_error"] = f"{type(error).__name__}: {error}"
        print(f"Evaluation complete; optional plots unavailable. See {log}", flush=True)
    else:
        summary["plot_status"] = "complete"
    save_json(output / "summary.json", summary)


def export_results(output):
    """Publish checksummed evidence atomically, excluding the original campaign PCAPs."""
    campaign = output / "campaign"
    exports = sorted(
        p
        for p in output.rglob("*")
        if p.is_file() and not p.is_relative_to(campaign) and p != output / "checksums.json"
    )
    save_json(
        output / "checksums.json", {str(p.relative_to(output)): file_sha256(p) for p in exports}
    )
    archive_path = output.with_suffix(".zip")
    if archive_path.exists():
        raise ValueError("Result ZIP exists; choose a fresh output directory")
    temporary = archive_path.with_suffix(".zip.partial")
    # Do not delete another process's temporary archive if exclusive creation fails.
    archive = ZipFile(temporary, "x", ZIP_DEFLATED)
    try:
        with archive:
            for path in [*exports, output / "checksums.json"]:
                archive.write(path, str(path.relative_to(output)))
        temporary.rename(archive_path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return archive_path


def execute(bundle, output):
    if output.exists() or output.with_suffix(".zip").exists():
        raise ValueError("Results directory exists; use a fresh output directory")
    try:
        return _execute(bundle, output)
    except Exception as error:
        if output.exists():
            (output / "traceback.txt").write_text(traceback.format_exc())
            save_json(
                output / "run_status.json",
                {
                    "status": "failed",
                    "error": f"{type(error).__name__}: {error}",
                    "interpretation": "Partial evidence only; this run did not complete evaluation/export",
                },
            )
            try:
                archive = export_results(output)
                print(f"Download partial diagnostics: {archive}", flush=True)
            except Exception:
                # Preserve the original failure and also explain any export problem.
                (output / "export_traceback.txt").write_text(traceback.format_exc())
                print(f"Partial export failed; retained evidence in {output}", flush=True)
        raise


def _execute(bundle, output):
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise ValueError("Native extraction requires Linux x86_64")
    if output.exists() or output.with_suffix(".zip").exists():
        raise ValueError("Results directory exists; use a fresh output directory")
    metadata = verify_upload(bundle)
    if metadata.get("compatibility_suite") != "controlled-v1":
        raise ValueError("Old input bundle; regenerate it with the updated evaluation packager")
    for task in ("binary", "multiclass"):
        path = ROOT / f"models/cicids_closedset_{task}/model.joblib"
        if file_sha256(path) != metadata["model_sha256"][task]:
            raise ValueError("Frozen model hash mismatch")
        training = json.loads(path.with_name("training.json").read_text())
        if platform.python_version() != training["versions"]["python"]:
            raise ValueError("Python version differs from saved training environment")
        for package in ("numpy", "pandas", "scikit-learn", "joblib"):
            if importlib.metadata.version(package) != training["versions"][package]:
                raise ValueError(f"Saved model environment mismatch: {package}")
    capture = ROOT / "capture.zip"
    if file_sha256(capture) != metadata["capture_sha256"]:
        raise ValueError("Input capture hash mismatch")
    verify_capture(capture)
    output.mkdir(parents=True)
    logs = output / "logs"
    logs.mkdir()
    campaign = safe_extract(capture, output / "campaign")
    runs = load_runs(campaign)
    save_json(output / "input_bundle.json", metadata)
    java = ROOT / "runtime/cicflowmeter"
    if java.exists():
        raise ValueError("Java installation exists; use a fresh Colab workspace")
    os.environ["CICFLOWMETER_HOME"] = str(java)
    run_logged([sys.executable, "scripts/setup_cicflowmeter.py"], logs / "java_build.log")
    run_logged(["java", "-version"], logs / "java_version.log")
    run_logged(["tcpdump", "--version"], logs / "tcpdump_version.log")
    print("Running controlled extractor calculation checks...", flush=True)
    run_logged(
        [
            sys.executable,
            "processing/check_cicflowmeter_compatibility.py",
            "--output",
            str(output / "compatibility"),
        ],
        logs / "compatibility.log",
    )
    compatibility = json.loads((output / "compatibility/compatibility.json").read_text())
    print(
        f"Controlled checks: {compatibility['status']}; continuing frozen baseline scoring.",
        flush=True,
    )
    run_logged(
        [
            sys.executable,
            "processing/build_vm_flow_dataset.py",
            "--campaign",
            str(campaign),
            "--output",
            str(output / "dataset"),
        ],
        logs / "dataset.log",
    )
    run_logged(
        [
            sys.executable,
            "ml/evaluate_vm.py",
            "--data",
            str(output / "dataset"),
            "--output",
            str(output / "evaluation"),
        ],
        logs / "evaluation.log",
    )
    report = json.loads((output / "evaluation/metrics.json").read_text())
    dataset = json.loads((output / "dataset/manifest.json").read_text())
    quarantine = json.loads((output / "dataset/quarantine.json").read_text())
    operations = Counter(op["label"] for run in runs for op in run["traffic"]["operations"])
    expected = set(LABELS.values())
    missing = sorted(expected - set(report["class_counts"]))
    attack = report["metrics"]["binary"]["per_class"].get("ATTACK", {})
    summary = {
        "campaign": metadata["campaign"],
        "capture_sha256": metadata["capture_sha256"],
        "segments": len(runs),
        "packets": sum(
            s["validation"]["packet_count"] for s in verify_capture(capture)["segments"]
        ),
        "operation_counts": dict(operations),
        "accepted_flows": report["flows"],
        "accepted_by_category": report["class_counts"],
        "accepted_by_segment": dataset["accepted_by_run"],
        "quarantined_flows": len(quarantine),
        "quarantine_reasons": dict(Counter(q["reason"] for q in quarantine)),
        "missing_intended_categories": missing,
        "coverage_complete": not missing,
        "binary_attack_precision": attack.get("precision"),
        "binary_attack_recall": attack.get("recall"),
        "binary_attack_f1": attack.get("f1"),
        "benign_false_positive_rate": attack.get("false_positive_rate"),
        "models_sha256": report["models_sha256"],
        "input_upload_sha256": file_sha256(bundle),
        "interpretation": "One correlated lab campaign; no retraining, tuning, or broad generalization claim",
        "untested_model_categories": ["Bot", "DDoS"],
        "controlled_extractor_checks": {
            key: compatibility[key]
            for key in (
                "status",
                "native_execution",
                "cases",
                "completed_cases",
                "unexpected_differences",
                "documented_behaviors",
                "original_csv_equivalence",
            )
        },
    }
    present_results(report, summary, output)
    # Preserve build/runtime provenance without duplicating the original PCAP archive.
    save_json(
        output / "java_installation.json", json.loads((java / "installation.json").read_text())
    )
    save_json(
        output / "runtime.json",
        {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "packages": {
                p: importlib.metadata.version(p)
                for p in ("numpy", "pandas", "scikit-learn", "joblib", "matplotlib")
            },
        },
    )
    for task in ("binary", "multiclass"):
        path = ROOT / f"models/cicids_closedset_{task}/model.joblib"
        if file_sha256(path) != metadata["model_sha256"][task]:
            raise ValueError("Model changed during evaluation")
    save_json(output / "run_status.json", {"status": "complete"})
    archive_path = export_results(output)
    print(json.dumps(summary, indent=2))
    print(f"Download results: {archive_path}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    execute(args.bundle.resolve(), args.output.resolve())


if __name__ == "__main__":
    main()
