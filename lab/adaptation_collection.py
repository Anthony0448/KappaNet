"""Collect the predeclared adaptation batch on two already isolated VMs."""

import json
import os
import secrets
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from lab.adaptation_plan import PARTITIONS, PLAN_ID
from lab.common import ROOT, digest, save_json


def collect(role):
    batch = uuid.uuid4().hex
    folder = ROOT / "data/adaptation" / batch
    folder.mkdir(parents=True)
    index = {
        "format": "kappanet-adaptation-collection-v1",
        "plan_id": PLAN_ID,
        "batch_id": batch,
        "status": "incomplete",
        "campaigns": [],
    }
    stop = threading.Event()
    if role == "receiver":
        subprocess.run(["sudo", "-v"], check=True)

        def keep_sudo():
            while not stop.wait(60):
                subprocess.run(["sudo", "-n", "-v"], check=False)

        threading.Thread(target=keep_sudo, daemon=True).start()
    try:
        for number, partition in enumerate(PARTITIONS):
            print(f"Campaign {number + 1}/{len(PARTITIONS)}: {partition}", flush=True)
            env = dict(os.environ, KAPPANET_CAMPAIGN_INDEX=str(number), KAPPANET_BATCH_ID=batch)
            command = [
                sys.executable,
                "-m",
                "lab.mixed_lab",
                role,
                "--seed",
                str(secrets.randbits(63)),
                "--segments",
                "22",
            ]
            capture = None
            with subprocess.Popen(
                command, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE
            ) as child:
                for line in child.stdout:
                    print(line, end="", flush=True)
                    if line.startswith("Capture bundle: ") and line.rstrip().endswith(
                        " (complete)"
                    ):
                        capture = Path(
                            line[len("Capture bundle: ") :].rstrip().removesuffix(" (complete)")
                        )
                if child.wait():
                    raise RuntimeError("Campaign failed; saved earlier captures remain intact")
            if role == "receiver":
                if capture is None:
                    raise ValueError("Receiver did not produce a complete capture ZIP")
                index["campaigns"].append(
                    {
                        "index": number,
                        "partition": partition,
                        "path": str(capture.relative_to(ROOT)),
                        "sha256": digest(capture),
                    }
                )
                save_json(folder / "index.json", index)
        index["status"] = "complete"
        save_json(folder / "index.json", index)
        if role == "receiver":
            portable = {
                **index,
                "campaigns": [
                    {**row, "path": f"captures/{Path(row['path']).name}"}
                    for row in index["campaigns"]
                ],
            }
            with ZipFile(folder.with_suffix(".zip"), "x", ZIP_DEFLATED) as archive:
                archive.writestr("index.json", json.dumps(portable, indent=2))
                for row, portable_row in zip(
                    index["campaigns"], portable["campaigns"], strict=True
                ):
                    archive.write(ROOT / row["path"], portable_row["path"])
            print(f"Transfer this collection: {folder.with_suffix('.zip')}", flush=True)
        print(f"Collection index: {folder / 'index.json'}", flush=True)
    finally:
        stop.set()


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("generator", "receiver"):
        raise SystemExit("Expected generator or receiver")
    collect(sys.argv[1])
