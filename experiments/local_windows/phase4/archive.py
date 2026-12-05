"""Package validated captures and verify collection provenance on replay."""
import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path

from extract import read_session
from plan import LAYOUTS, PROTOCOL, schedule

COLLECTION_FILES = ("collect.sh", "plan.py", "sender.py", "service.py", "extract.py", "archive.py")
SESSION_SUFFIXES = (".schedule.json", ".pcap", ".tcpdump.log", ".sender.jsonl",
                    ".sender.err.log", ".validation.json")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_hashes(names):
    return {name: digest(Path(__file__).with_name(name).read_bytes()) for name in names}


def session_plans(stage):
    return [schedule(stage, index) for index in range(len(LAYOUTS[stage]))]


def filenames(plans):
    return ["environment.txt", "service.log", "sessions.txt"] + [
        plan["session"] + suffix for plan in plans for suffix in SESSION_SUFFIXES
    ]


def package(stage, directory):
    plans = session_plans(stage)
    files = filenames(plans)
    manifest = {"protocol": PROTOCOL, "stage": stage,
                "sessions": [plan["session"] for plan in plans],
                "source_sha256": source_hashes(COLLECTION_FILES),
                "files_sha256": {name: digest((directory / name).read_bytes()) for name in files}}
    output = directory / "captures_phase4.zip"
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in files:
            archive.write(directory / name, name)
        archive.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
    return output


def read_capture(path):
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        stage = manifest["stage"]
        if manifest["protocol"] != PROTOCOL or stage not in LAYOUTS:
            raise ValueError("Unknown Phase 4 capture protocol or stage")
        plans = session_plans(stage)
        files = filenames(plans)
        if sorted(archive.namelist()) != sorted([*files, "manifest.json"]):
            raise ValueError("Unexpected, duplicate or missing capture archive members")
        if manifest["sessions"] != [plan["session"] for plan in plans]:
            raise ValueError("Session layout does not match the protocol")
        if manifest["source_sha256"] != source_hashes(COLLECTION_FILES):
            raise ValueError("Capture was made with a different version of the collection scripts")
        content = {name: archive.read(name) for name in files}
        if {name: digest(blob) for name, blob in content.items()} != manifest["files_sha256"]:
            raise ValueError("Capture archive member hash mismatch")
        rows = []
        for plan in plans:
            stem = plan["session"]
            if json.loads(content[stem + ".schedule.json"]) != plan:
                raise ValueError(f"Unexpected schedule for {stem}")
            rows.extend(read_session(io.BytesIO(content[stem + ".pcap"]), plan,
                                     content[stem + ".tcpdump.log"].decode(),
                                     content[stem + ".sender.jsonl"].decode()))
    return stage, rows, manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=LAYOUTS)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(package(args.stage, args.directory))
