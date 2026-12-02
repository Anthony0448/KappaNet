"""Conservative flow labeling from manifest, journal, endpoints, ports and time."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from lab.common import LABELS, ROOT, cli_entry, digest, epoch, save_json
from lab.extraction import EXTRACTOR_VERSION, IDENTIFIERS, read_features
from lab.schema import MEASUREMENTS

META = {"experiment_id", "scenario", "label"}


def flow_tuple(row: dict) -> tuple:
    def integer(value) -> int:
        result = int(value)
        if result != float(value):
            raise ValueError("Nonintegral port or protocol")
        return result

    return (
        str(row["src_ip"]),
        integer(row["src_port"]),
        str(row["dst_ip"]),
        integer(row["dst_port"]),
        integer(row["protocol"]),
    )


def label_flow(
    row: dict, manifest: dict, *, swapped_ip_fields: bool = False
) -> tuple[str | None, str]:
    if manifest.get("status") != "completed":
        return None, "failed_experiment"
    traffic = manifest["traffic"]
    if traffic.get("status") != "completed":
        return None, "failed_traffic"
    scenario = manifest["scenario"]
    if scenario not in LABELS or traffic["label"] != LABELS[scenario]:
        raise ValueError("Manifest scenario/label mismatch")
    observed = flow_tuple(row)
    if swapped_ip_fields:
        # Upstream 0.4.0 exports reversed IP fields with unswapped ports.
        # Correct only tuple interpretation for labeling; preserve raw measurements.
        observed = (observed[2], observed[1], observed[0], observed[3], observed[4])
    reverse = (observed[2], observed[3], observed[0], observed[1], observed[4])
    candidates = []
    for operation in traffic["operations"]:
        if "src_port" not in operation:
            continue
        key = flow_tuple(operation)
        if observed == key or reverse == key:
            candidates.append(operation)
    if not candidates:
        return None, "unmatched_endpoints_ports_or_journal"
    timestamp = pd.to_datetime(
        row["timestamp"], format="%Y-%m-%d %H:%M:%S", utc=True, errors="raise"
    )
    if pd.isna(timestamp):
        return None, "missing_timestamp"
    start = timestamp.timestamp()
    end = start + float(row["flow_duration"]) + 1.0  # unknown subsecond offset
    tolerance = manifest["configuration"]["experiment"]["clock_tolerance_seconds"]
    if start - tolerance < epoch(traffic["start"]) or end + tolerance > epoch(traffic["end"]):
        return None, "scenario_boundary_ambiguous"
    matching = [
        op
        for op in candidates
        if epoch(op["end"]) + tolerance >= start and epoch(op["start"]) - tolerance <= end
    ]
    if len(matching) != 1:
        return None, "operation_time_ambiguous"
    if not matching[0]["success"]:
        return None, "failed_operation"
    return LABELS[scenario], "matched"


def validate_dataset(path: Path, schema_path: Path | None = None) -> tuple[pd.DataFrame, list[str]]:
    frame = pd.read_csv(path)
    from lab.windows import META as WINDOW_META
    from lab.windows import TEMPORAL

    windowed = "observation_id" in frame
    metadata = WINDOW_META if windowed else META
    if frame.empty or not META <= set(frame.columns) or frame[list(META)].isna().any().any():
        raise ValueError("Dataset must contain labeled rows and all metadata columns")
    if not set(frame.label) <= set(LABELS.values()):
        raise ValueError("Unknown or ambiguous labels in training dataset")
    if (frame.groupby("experiment_id").label.nunique() > 1).any():
        raise ValueError("An experiment contains conflicting labels")
    expected = frame.scenario.map(LABELS)
    if expected.isna().any() or not expected.eq(frame.label).all():
        raise ValueError("Dataset scenario/label mismatch")
    features = [c for c in frame.columns if c not in metadata]
    allowed = set(MEASUREMENTS)
    if windowed:
        allowed = {f"temporal_{c}" for c in TEMPORAL} | {"cic_flow_count"}
        allowed |= {
            f"cic_{c}_{stat}" for c in MEASUREMENTS for stat in ("sum", "mean", "std", "min", "max")
        }
        if frame.observation_id.duplicated().any() or frame[list(metadata)].isna().any().any():
            raise ValueError("Duplicate observation IDs or missing provenance")
    if not features or not set(features) <= allowed:
        raise ValueError("No measurements or identifier leakage detected")
    frame[features] = frame[features].apply(pd.to_numeric, errors="raise")
    if schema_path:
        schema = json.loads(schema_path.read_text())
        if schema["features"] != features or schema["dataset_sha256"] != digest(path):
            raise ValueError("Dataset schema/hash mismatch")
    return frame, features


def build_dataset(manifests: Path, features: Path, output: Path) -> dict:
    accepted, quarantine, provenance = [], [], []
    reference = None
    seen = set()
    seen_pcaps = set()
    for path in sorted(manifests.glob("*.json")):
        if path.name.endswith((".traffic.json", ".capture.json")):
            continue
        manifest = json.loads(path.read_text())
        if "experiment_id" not in manifest or "scenario" not in manifest:
            continue
        experiment_id = manifest["experiment_id"]
        if experiment_id in seen:
            raise ValueError("Duplicate experiment ID")
        seen.add(experiment_id)
        if manifest.get("status") != "completed":
            quarantine.append(
                {"experiment_id": experiment_id, "reason": "failed_experiment", "row": None}
            )
            continue
        traffic = manifest["traffic"]
        if (
            traffic["experiment_id"] != experiment_id
            or traffic["scenario"] != manifest["scenario"]
            or traffic["generator_ip"] != manifest["generator_ip"]
            or traffic["victim_ip"] != manifest["victim_ip"]
        ):
            raise ValueError("Manifest/journal identity mismatch")
        pcap_hash = manifest["pcap_validation"]["sha256"]
        if pcap_hash in seen_pcaps:
            raise ValueError("Same capture reused across experiment IDs; would leak between splits")
        seen_pcaps.add(pcap_hash)
        capture = manifest["capture_file"]
        if Path(capture).name != capture or not capture.endswith(".pcap"):
            raise ValueError("Invalid manifest capture path")
        feature_path = features / (Path(capture).stem + ".csv")
        extraction_path = feature_path.with_suffix(".extraction.json")
        extraction = json.loads(extraction_path.read_text())
        if (
            extraction["implementation"] != "hieulw/cicflowmeter"
            or extraction["version"] != EXTRACTOR_VERSION
            or extraction["duration_unit"] != "seconds"
            or extraction["timestamp_timezone"] != "UTC"
            or extraction["timestamp_precision_seconds"] != 1
            or extraction["ip_field_semantics"] != "swapped_ips_relative_to_ports"
        ):
            raise ValueError("Unsupported extraction contract")
        if extraction["pcap"]["sha256"] != manifest["pcap_validation"]["sha256"] or extraction[
            "output_sha256"
        ] != digest(feature_path):
            raise ValueError("Extraction artifact hash mismatch")
        frame = read_features(feature_path)
        measurements = [c for c in frame.columns if c not in IDENTIFIERS]
        if reference is None:
            reference = measurements
        elif measurements != reference:
            raise ValueError("Feature schema differs across experiments")
        for index, row in enumerate(frame.to_dict("records")):
            label, reason = label_flow(row, manifest, swapped_ip_fields=True)
            if label is None:
                quarantine.append({"experiment_id": experiment_id, "row": index, "reason": reason})
            else:
                accepted.append(
                    {
                        **{c: row[c] for c in measurements},
                        "experiment_id": experiment_id,
                        "scenario": manifest["scenario"],
                        "label": label,
                    }
                )
        provenance.append({"manifest": path.name, "sha256": digest(path), "extraction": extraction})
    output.parent.mkdir(parents=True, exist_ok=True)
    save_json(output.with_name("quarantine.json"), quarantine)
    if not accepted:
        raise ValueError("No unambiguous labeled flows; inspect quarantine.json")
    pd.DataFrame(accepted).to_csv(output, index=False)
    frame, columns = validate_dataset(output)
    stats = {
        "flows": len(frame),
        "experiments": frame.experiment_id.nunique(),
        "labels": frame.label.value_counts().to_dict(),
        "quarantined": len(quarantine),
        "runs_per_class": frame.groupby("label").experiment_id.nunique().to_dict(),
        "missing_values": int(frame[columns].isna().sum().sum()),
        "infinite_values": int(np.isinf(frame[columns].to_numpy(dtype=float)).sum()),
    }
    save_json(
        output.with_suffix(".schema.json"),
        {
            "features": columns,
            "metadata": sorted(META),
            "dataset_sha256": digest(output),
            "provenance": provenance,
        },
    )
    save_json(output.with_suffix(".stats.json"), stats)
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifests", type=Path, default=ROOT / "data/manifests")
    parser.add_argument("--features", type=Path, default=ROOT / "data/features")
    parser.add_argument("--output", type=Path, default=ROOT / "data/processed/combined.csv")
    args = parser.parse_args()
    print(json.dumps(build_dataset(args.manifests, args.features, args.output), indent=2))


if __name__ == "__main__":
    cli_entry(main)
