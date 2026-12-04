#!/usr/bin/env python3
"""Build the pinned, original Java CICFlowMeter (separate from Python dependencies)."""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import ROOT, cli_entry, digest, save_json, utc_now
from lab.extraction import EXTRACTOR_VERSION, IMPLEMENTATION

UPSTREAM = "https://github.com/ahlashkari/CICFlowMeter.git"


def run(*args: str) -> str:
    result = subprocess.run(args, check=True, text=True, capture_output=True)
    return (result.stdout + result.stderr).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Existing clean pinned upstream checkout")
    parser.add_argument("--output", type=Path, default=ROOT / "runtime/cicflowmeter")
    parser.add_argument("--build-only", action="store_true", help="Skip native runtime smoke check")
    args = parser.parse_args()
    if not args.build_only and (
        platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}
    ):
        raise ValueError(
            "Upstream's bundled native library requires Linux x86_64; see docs/cicflowmeter.md"
        )
    for tool in ("git", "mvn", "java"):
        if not shutil.which(tool):
            raise ValueError(f"Install {tool} first; see docs/cicflowmeter.md")
    output = args.output.resolve()
    if output.exists():
        raise ValueError("Installation directory exists; choose a fresh --output")
    source = args.source.resolve() if args.source else ROOT / "runtime/cicflowmeter-source"
    if not source.exists():
        source.parent.mkdir(parents=True, exist_ok=True)
        run("git", "clone", UPSTREAM, str(source))
        run("git", "-C", str(source), "checkout", "--detach", EXTRACTOR_VERSION)
    if run("git", "-C", str(source), "rev-parse", "HEAD") != EXTRACTOR_VERSION:
        raise ValueError(f"Source checkout must be pinned to {EXTRACTOR_VERSION}")
    if run("git", "-C", str(source), "status", "--porcelain"):
        raise ValueError("Upstream source must be unmodified")
    output.mkdir(parents=True)
    run(
        "mvn",
        "-B",
        "-f",
        str(ROOT / "scripts/cicflowmeter-pom.xml"),
        f"-Dcic.source={source}",
        f"-Dcic.output={output}",
        "package",
    )
    shutil.copy2(output / "build/classes.jar", output / "classes.jar")
    native = source / "jnetpcap/linux/jnetpcap-1.4.r1425"
    for path in [native / "jnetpcap.jar", *native.glob("*.so")]:
        shutil.copy2(path, output / path.name)
    # Keep upstream notices with the external build artifacts.
    for path in [source / "LICENSE.txt", native / "COPYING", native / "COPYING.LESSER"]:
        shutil.copy2(path, output / path.name)
    native_verified = False
    if not args.build_only:
        # Class initialization triggers System.loadLibrary and detects architecture/libpcap issues.
        run(
            "java",
            f"-Djava.library.path={output}",
            "-cp",
            str(output / "*"),
            str(ROOT / "scripts/CicFlowMeterProbe.java"),
        )
        native_verified = True
    save_json(
        output / "installation.json",
        {
            "implementation": IMPLEMENTATION,
            "version": EXTRACTOR_VERSION,
            "upstream": UPSTREAM,
            "created": utc_now(),
            "java": run("java", "-XshowSettings:properties", "-version"),
            "native_verified": native_verified,
            "build_descriptor_sha256": digest(ROOT / "scripts/cicflowmeter-pom.xml"),
            "artifacts": {
                p.name: digest(p) for p in sorted(output.iterdir()) if p.suffix in {".jar", ".so"}
            },
        },
    )
    print(f"Original Java CICFlowMeter built at {output}")
    if args.build_only:
        print("Native extraction is unverified; run a pilot PCAP on Linux x86_64.")


if __name__ == "__main__":
    cli_entry(main)
