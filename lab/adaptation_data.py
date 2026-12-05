"""Standard-library verification for predeclared, disjoint VM campaign partitions."""

import hashlib
import io
import json
from zipfile import ZipFile

from lab.adaptation_plan import PARTITIONS, PLAN_ID
from lab.archive_validation import archive_members


def verify_collection(path):
    with ZipFile(path) as archive:
        names = archive_members(archive)
        index = json.loads(archive.read("index.json"))
        if (
            index.get("format") != "kappanet-adaptation-collection-v1"
            or index.get("status") != "complete"
        ):
            raise ValueError(
                "A complete adaptation collection is required; historical captures are development only"
            )
        rows = index["campaigns"]
        if len(rows) != len(PARTITIONS) or index.get("plan_id") != PLAN_ID:
            raise ValueError("Incomplete or changed collection plan")
        if set(names) != {"index.json", *(r["path"] for r in rows)}:
            raise ValueError("Collection inventory mismatch")
        seen_campaigns, seen_pcaps, seen_seeds, seen_indices = set(), set(), set(), set()
        source_snapshot = None
        for row in rows:
            number = row["index"]
            if (
                type(number) is not int
                or number in seen_indices
                or not 0 <= number < len(PARTITIONS)
            ):
                raise ValueError("Duplicate/invalid campaign index")
            seen_indices.add(number)
            if row["partition"] != PARTITIONS[number]:
                raise ValueError("Changed predeclared partition")
            data = archive.read(row["path"])
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise ValueError("Campaign archive hash mismatch")
            with ZipFile(io.BytesIO(data)) as capture:
                files = archive_members(capture)
                manifest = json.loads(capture.read("manifest.json"))
                if (
                    manifest.get("status") != "complete"
                    or manifest.get("protocol") != "automixed-v1"
                ):
                    raise ValueError("Incomplete campaign")
                expected = {
                    "plan_id": PLAN_ID,
                    "index": number,
                    "partition": PARTITIONS[number],
                    "batch_id": index["batch_id"],
                }
                if (
                    manifest.get("collection") != expected
                    or manifest.get("workload_version") != "kappanet-bounded-v3"
                ):
                    raise ValueError("Campaign collection provenance mismatch")
                snapshot = (manifest.get("source_sha256"), manifest.get("requirements_sha256"))
                if not snapshot[0] or not snapshot[1]:
                    raise ValueError("Missing collection source provenance")
                if source_snapshot is not None and source_snapshot != snapshot:
                    raise ValueError("Collection code changed between campaign partitions")
                source_snapshot = snapshot
                if manifest["expected_segments"] != 22 or len(manifest["segments"]) != 22:
                    raise ValueError("All 22 segments are required")
                if manifest["campaign"] in seen_campaigns or manifest["seed"] in seen_seeds:
                    raise ValueError("Reused campaign or seed")
                seen_campaigns.add(manifest["campaign"])
                seen_seeds.add(manifest["seed"])
                if set(files) != set(manifest["files_sha256"]) | {"manifest.json"}:
                    raise ValueError("Campaign inventory mismatch")
                for name, digest in manifest["files_sha256"].items():
                    if hashlib.sha256(capture.read(name)).hexdigest() != digest:
                        raise ValueError("Campaign member hash mismatch")
                for segment in manifest["segments"]:
                    digest = segment["validation"]["sha256"]
                    if digest in seen_pcaps or digest != manifest["files_sha256"][segment["pcap"]]:
                        raise ValueError("Reused/changed capture across campaign partitions")
                    seen_pcaps.add(digest)
        return index


def verify_bundle(path):
    with ZipFile(path) as archive:
        names = archive_members(archive)
        meta = json.loads(archive.read("bundle.json"))
        if meta.get("format") != "kappanet-adaptation-v1":
            raise ValueError("Expected adaptation bundle")
        if set(names) != set(meta["files_sha256"]) | {"bundle.json"}:
            raise ValueError("Adaptation bundle inventory mismatch")
        for name, expected in meta["files_sha256"].items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError("Adaptation bundle hash mismatch")
        return meta
