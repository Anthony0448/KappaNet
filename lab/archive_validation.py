"""Standard-library archive validation shared by local packaging and Colab bootstrap."""

import hashlib
import json
import stat
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

MAX_BYTES = 1_000_000_000


def file_sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def archive_members(archive):
    entries = archive.infolist()
    names = [item.filename for item in entries]
    if len(names) != len(set(names)) or sum(i.file_size for i in entries) > MAX_BYTES:
        raise ValueError("Duplicate archive members or archive exceeds 1 GB")
    for item in entries:
        name = item.filename
        path = PurePosixPath(name)
        if (
            item.is_dir()
            or path.is_absolute()
            or ".." in path.parts
            or str(path) != name
            or "\\" in name
            or ":" in name
            or stat.S_ISLNK(item.external_attr >> 16)
        ):
            raise ValueError(f"Unsafe archive member: {name}")
    return names


def safe_extract(path, output):
    output = Path(output)
    if output.exists():
        raise ValueError(f"Output exists: {output}; use a fresh directory")
    with ZipFile(path) as archive:
        names = archive_members(archive)
        # Check CRC before creating an output directory.
        if archive.testzip() is not None:
            raise ValueError("Corrupt archive")
        output.mkdir(parents=True)
        for name in names:
            destination = output / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(name) as source, destination.open("xb") as target:
                while chunk := source.read(1024 * 1024):
                    target.write(chunk)
    return output


def verify_upload(path):
    with ZipFile(path) as archive:
        names = archive_members(archive)
        metadata = json.loads(archive.read("bundle.json"))
        if metadata.get("format") != "kappanet-colab-v1":
            raise ValueError("Unsupported upload bundle")
        hashes = metadata["files_sha256"]
        if set(names) != set(hashes) | {"bundle.json"}:
            raise ValueError("Upload inventory does not match archive")
        for name, expected in hashes.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError(f"Upload checksum mismatch: {name}")
        if hashes.get("capture.zip") != metadata["capture_sha256"]:
            raise ValueError("Capture inventory mismatch")
        for task, expected in metadata["model_sha256"].items():
            if hashes.get(f"models/cicids_closedset_{task}/model.joblib") != expected:
                raise ValueError("Model inventory mismatch")
        return metadata


def verify_capture(path):
    with ZipFile(path) as archive:
        names = archive_members(archive)
        metadata = json.loads(archive.read("manifest.json"))
        if metadata.get("protocol") != "automixed-v1" or metadata.get("status") != "complete":
            raise ValueError("A complete automixed-v1 capture is required")
        if not 1 <= len(metadata["segments"]) == metadata["expected_segments"] <= 24:
            raise ValueError("Incomplete segment count")
        if set(names) != set(metadata["files_sha256"]) | {"manifest.json"}:
            raise ValueError("Capture inventory does not match archive")
        for name, expected in metadata["files_sha256"].items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError(f"Capture checksum mismatch: {name}")
        return metadata
