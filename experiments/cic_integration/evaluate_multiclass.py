"""Evaluate the frozen CIC multiclass model on prerecorded, independently labeled flows."""

import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import sys

import pandas as pd
import sklearn

MODEL_HASH = "e3dce5c67db6298daac9b0a3511127463ba946a43140da7f66b343e5305d5a6c"
TRAINING_HASH = "e21c8602c94ba8a9dfb4b1923b4e22b35c12648e594b62ece449e9c93f4ea07d"
PCAP_FORMATS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1000),
    bytes.fromhex("a1b2c3d4"): (">", 1000),
    bytes.fromhex("4d3cb2a1"): ("<", 1),
    bytes.fromhex("a1b23c4d"): (">", 1),
}
KEY = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "start_utc"]
LABEL_TIME = "%Y-%m-%dT%H:%M:%SZ"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pcap_bounds(path):
    """Read only record headers and return the inclusive packet span in nanoseconds."""
    file_size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in PCAP_FORMATS:
            raise ValueError(f"Expected classic PCAP: {path}")
        endian, ns_per_tick = PCAP_FORMATS[header[:4]]
        if struct.unpack_from(endian + "HH", header, 4) != (2, 4):
            raise ValueError(f"Unsupported PCAP version: {path}")
        snaplen = struct.unpack_from(endian + "I", header, 16)[0]
        first, last = None, None
        record = struct.Struct(endian + "4I")
        while (offset := stream.tell()) < file_size:
            raw = stream.read(record.size)
            if len(raw) != record.size:
                raise ValueError(f"Truncated packet header: {path}")
            seconds, ticks, captured, original = record.unpack(raw)
            if not 0 < captured <= min(original, snaplen) or offset + record.size + captured > file_size:
                raise ValueError(f"Invalid packet length: {path}")
            fraction = ticks * ns_per_tick
            if fraction >= 10**9:
                raise ValueError(f"Invalid packet timestamp: {path}")
            timestamp = seconds * 10**9 + fraction
            first = timestamp if first is None else min(first, timestamp)
            last = timestamp if last is None else max(last, timestamp)
            stream.seek(captured, 1)
    if first is None:
        raise ValueError(f"Empty PCAP: {path}")
    return first, last


def plan(manifest):
    spec = json.loads(manifest.read_text())
    if type(spec["seed"]) is not int or not spec["segments"]:
        raise ValueError("Provide an integer seed and at least one capture segment")
    segments = sorted(spec["segments"], key=lambda row: row["id"])
    if len({row["id"] for row in segments}) != len(segments):
        raise ValueError("Segment IDs must be unique")
    rng = random.Random(spec["seed"])
    rng.shuffle(segments)
    cursor, hashes, partitions = 0, set(), {}
    for segment in segments:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", segment["id"]):
            raise ValueError("Use letters, digits, hyphens or underscores in segment IDs")
        partition = segment["partition"]
        if partition not in ("heldout", "exploratory") or not all(
            isinstance(segment[field], str) and segment[field].strip()
            for field in ("source_capture", "split_evidence", "label_source")
        ):
            raise ValueError("Each segment needs a partition, source capture and evidence")
        if partitions.setdefault(segment["source_capture"], partition) != partition:
            raise ValueError("Keep all segments from one source capture in the same partition")
        if ("labels_csv" in segment) == ("uniform_label" in segment):
            raise ValueError("Provide exactly one of labels_csv and uniform_label")
        pcap = (manifest.parent / segment["pcap"]).resolve()
        pcap_hash = sha(pcap)
        if pcap_hash in hashes:
            raise ValueError(f"Repeated PCAP bytes: {pcap}")
        hashes.add(pcap_hash)
        first, last = pcap_bounds(pcap)
        # Put the start of the original first packet's second on the virtual clock.
        # This preserves its fractional offset, despite the Java flow timestamp precision.
        origin = first // 10**9 * 10**9
        cursor += rng.randint(1, 15)
        end = cursor + (last - origin) // 10**9 + 1
        yield segment, pcap, dict(
            pcap_sha256=pcap_hash, source_first_packet_ns=first, source_last_packet_ns=last,
            original_start_second=origin // 10**9, virtual_offset_seconds=cursor,
            virtual_end_seconds_exclusive=end,
        )
        cursor = end


def attach_labels(frame, segment, base, classes):
    frame = frame.copy()
    frame["label"] = None
    frame["label_status"] = "unmatched"
    unused = 0
    label_hash = None
    if "uniform_label" in segment:
        frame["label"] = segment["uniform_label"]
    else:
        source = (base / segment["labels_csv"]).resolve()
        label_hash = sha(source)
        reference = pd.read_csv(source, keep_default_na=False)
        if len(reference.columns) != len(KEY) + 1 or set(reference) != set(KEY + ["label"]):
            raise ValueError("Reference CSV must contain just the five-tuple, start_utc and label")
        if reference.empty or reference[KEY + ["label"]].eq("").any().any():
            raise ValueError("Reference keys and labels must be complete")
        if not reference.start_utc.str.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z").all():
            raise ValueError("Reference start_utc must be second-precision UTC")
        pd.to_datetime(reference.start_utc, format=LABEL_TIME, utc=True, errors="raise")
        for col, limit in (("src_port", 65535), ("dst_port", 65535), ("protocol", 255)):
            if not pd.api.types.is_integer_dtype(reference[col]) or not reference[col].between(0, limit).all():
                raise ValueError(f"Invalid reference {col}")
        ref_key = pd.MultiIndex.from_frame(reference[KEY])
        flow_key = pd.MultiIndex.from_frame(frame[KEY])
        match_count = pd.Series(ref_key.isin(flow_key))
        ambiguous = flow_key.duplicated(keep=False) | flow_key.isin(ref_key[ref_key.duplicated(keep=False)])
        frame.loc[ambiguous, "label_status"] = "ambiguous"
        unique_ref = reference.loc[~ref_key.duplicated(keep=False)].set_index(KEY)["label"]
        frame.loc[~ambiguous, "label"] = unique_ref.reindex(flow_key[~ambiguous]).to_numpy()
        unused = int((~match_count).sum())
    known = frame.label.isin(classes)
    frame.loc[frame.label.notna() & ~known, "label_status"] = "unsupported_label"
    frame.loc[known, "label_status"] = "scored"
    return frame, unused, label_hash


def summarize(frame, classes, output, partition):
    output.mkdir()
    scored = frame[frame.label_status == "scored"]
    confusion = pd.crosstab(scored.label, scored.prediction).reindex(
        index=classes, columns=classes, fill_value=0
    )
    confusion.rename_axis("actual_label").to_csv(output / "confusion.csv")
    scores = []
    for label in classes:
        support = int(confusion.loc[label].sum())
        predictions = int(confusion[label].sum())
        correct = int(confusion.at[label, label])
        scores.append(dict(
            label=label, support=support, predicted=predictions, correct=correct,
            precision=(correct / predictions if predictions else None),
            recall=(correct / support if support else None),
            f1=(2 * correct / (support + predictions) if support else None),
        ))
    pd.DataFrame(scores).to_csv(output / "per_class.csv", index=False)
    benign = scores[classes.index("BENIGN")]
    count = len(scored)
    covered = [row for row in scores if row["support"]]
    summary = dict(
        partition=partition, total_flows=len(frame), scored_flows=count,
        label_status={name: int(value) for name, value in frame.label_status.value_counts().items()},
        accuracy=(sum(row["correct"] for row in covered) / count if count else None),
        macro_f1_supported_in_test=(sum(row["f1"] for row in covered) / len(covered) if covered else None),
        untested_labels=[row["label"] for row in scores if not row["support"]],
        benign_flows=benign["support"], benign_false_alarms=benign["support"] - benign["correct"],
        benign_false_alarm_rate=(
            (benign["support"] - benign["correct"]) / benign["support"] if benign["support"] else None
        ),
    )
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def run(args):
    sys.path.insert(0, str(args.partner))
    from lab.extraction import CONTRACT, TIMESTAMP_FORMAT, extract_one
    from lab.schema import CIC_FEATURES

    model = args.partner / "models/cicids_closedset_multiclass/model.joblib"
    training = model.with_name("training.json")
    if sha(model) != MODEL_HASH or sha(training) != TRAINING_HASH:
        raise ValueError("Frozen model or training manifest hash differs from the reviewed CIC bundle")
    spec = json.loads(training.read_text())
    classes = spec["training_labels"]
    if spec["features"] != list(CIC_FEATURES) or sklearn.__version__ != spec["versions"]["scikit-learn"]:
        raise ValueError("Use the partner's ordered CIC feature schema and pinned scikit-learn environment")

    scheduled = list(plan(args.manifest))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "run.json").write_text(json.dumps(dict(
        manifest_sha256=sha(args.manifest), model_sha256=MODEL_HASH, training_sha256=TRAINING_HASH,
        seed=json.loads(args.manifest.read_text())["seed"], extractor=CONTRACT,
        scikit_learn=sklearn.__version__,
    ), indent=2) + "\n")
    frames, schedule = [], []
    for segment, pcap, timing in scheduled:
        folder = args.output / "segments" / segment["id"]
        if args.cached_native is None:
            normalized = extract_one(pcap, folder)
        else:
            normalized = args.cached_native / f"{pcap.stem}.csv"
            folder.mkdir(parents=True)
        sidecar = normalized.with_suffix(".extraction.json")
        metadata = json.loads(sidecar.read_text())
        raw = normalized.parent / "raw" / f"{pcap.name}_Flow.csv"
        if (any(metadata.get(k) != v for k, v in CONTRACT.items())
                or metadata["pcap"]["sha256"] != timing["pcap_sha256"]
                or metadata["output_sha256"] != sha(normalized)
                or metadata["raw_output_sha256"] != sha(raw)
                or metadata["installation"].get("native_verified") is not True):
            raise ValueError(f"Native extraction provenance mismatch for {segment['id']}")
        flow = pd.read_csv(normalized, float_precision="round_trip")
        if list(flow.columns) != [*sorted(set(KEY[:-1]) | {"timestamp"}), *CIC_FEATURES]:
            raise ValueError("Unexpected normalized flow columns")
        original = pd.to_datetime(flow["timestamp"], format=TIMESTAMP_FORMAT, utc=True)
        flow["start_utc"] = original.dt.strftime(LABEL_TIME)
        seconds = original.dt.as_unit("s").astype("int64")
        flow["virtual_second"] = seconds - timing["original_start_second"] + timing["virtual_offset_seconds"]
        if (not flow["virtual_second"].between(
                timing["virtual_offset_seconds"], timing["virtual_end_seconds_exclusive"] - 1).all()
                or len(flow) != metadata["flow_count"]):
            raise ValueError("Flow count or timestamps disagree with the extraction evidence")

        predicted = folder / "model_predictions.csv"
        subprocess.run(
            [sys.executable, str(args.partner / "ml/cicids.py"), "predict",
             "--input", str(normalized), "--model", str(model), "--output", str(predicted)],
            check=True,
        )
        guesses = pd.read_csv(predicted)["prediction"]
        if len(guesses) != len(flow) or not guesses.isin(classes).all():
            raise ValueError("Unexpected predictions from the frozen model")
        flow = flow[KEY + ["virtual_second"]].assign(prediction=guesses)
        flow, unused, label_hash = attach_labels(flow, segment, args.manifest.parent, classes)
        flow.insert(0, "flow_row", range(1, len(flow) + 1))
        flow.insert(0, "segment", segment["id"])
        flow.insert(0, "partition", segment["partition"])
        frames.append(flow.sort_values("virtual_second", kind="stable"))
        schedule.append({**segment, **timing, "reference_sha256": label_hash,
                         "unmatched_reference_rows": unused, "extraction_sidecar": str(sidecar),
                         "normalized_sha256": metadata["output_sha256"],
                         "raw_sha256": metadata["raw_output_sha256"]})

    pd.DataFrame(schedule).to_csv(args.output / "schedule.csv", index=False)
    results = pd.concat(frames, ignore_index=True)
    results.to_csv(args.output / "predictions.csv", index=False)
    for partition, group in results.groupby("partition"):
        summarize(group, classes, args.output / partition, partition)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "partner", "output", "cached-native"):
        parser.add_argument("--" + name, type=lambda value: Path(value).resolve(),
                            required=name != "cached-native")
    run(parser.parse_args())
