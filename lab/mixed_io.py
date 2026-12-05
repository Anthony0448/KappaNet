"""Validate an unpacked receiver bundle before full-flow extraction."""

import ipaddress
import json
import re
from pathlib import Path

from lab.common import digest, epoch
from lab.mixed_scenarios import LABELS, PORTS


def load_runs(folder):
    manifest = json.loads((folder / "manifest.json").read_text())
    if manifest["protocol"] != "automixed-v1" or manifest["status"] != "complete":
        raise ValueError("Campaign is not complete automixed-v1")
    if not 1 <= len(manifest["segments"]) == manifest["expected_segments"] <= 24:
        raise ValueError("Incomplete campaign segment count")
    for name, expected in manifest["files_sha256"].items():
        if Path(name).name != name or digest(folder / name) != expected:
            raise ValueError("Campaign file hash mismatch")
    for endpoint in ("receiver_ip", "generator_ip"):
        if not ipaddress.ip_address(manifest[endpoint]).is_private:
            raise ValueError("Non-lab endpoint")
    result, seen = [], set()
    for index, segment in enumerate(manifest["segments"]):
        for key in ("journal", "pcap"):
            name = segment[key]
            if Path(name).name != name or name not in manifest["files_sha256"]:
                raise ValueError("Missing hashed segment artifact")
        logname = Path(segment["pcap"]).stem + ".tcpdump.log"
        if logname not in manifest["files_sha256"]:
            raise ValueError("Missing hashed capture log")
        drops = re.search(r"(\d+) packets? dropped by kernel", (folder / logname).read_text())
        if drops is None or int(drops[1]) != 0:
            raise ValueError("Capture reports missing/positive drops")
        journal = json.loads((folder / segment["journal"]).read_text())
        if segment["dropped"] != 0 or segment["validation"]["sha256"] != digest(
            folder / segment["pcap"]
        ):
            raise ValueError("Capture drops or hash mismatch")
        if segment["validation"]["sha256"] in seen:
            raise ValueError("Reused capture")
        seen.add(segment["validation"]["sha256"])
        if (
            journal.get("clock", {}).get("verified") is not True
            or not 0 <= journal["clock"]["uncertainty"] <= 0.25
        ):
            raise ValueError("Missing verified clock mapping")
        for op in journal["operations"]:
            if (
                op["label"] not in LABELS.values()
                or ("scenario_id" in op and LABELS.get(op["scenario_id"]) != op["label"])
                or op["src_ip"] != manifest["generator_ip"]
                or op["dst_ip"] != manifest["receiver_ip"]
                or op["dst_port"] not in PORTS
            ):
                raise ValueError("Journal operation outside paired scope")
        result.append(
            {
                "experiment_id": f"{manifest['campaign']}_{index:03}",
                "scenario": "mixed",
                "capture_file": segment["pcap"],
                "pcap_sha256": segment["validation"]["sha256"],
                "start": epoch(segment["start"]),
                "end": epoch(segment["end"]),
                "traffic": {**journal, "random_seed": f"{journal['seed']}:{index}"},
                "campaign": manifest["campaign"],
                "campaign_manifest_sha256": digest(folder / "manifest.json"),
                "collection": manifest.get("collection"),
            }
        )
    return result
