#!/usr/bin/env python3
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import ROOT, cli_entry, digest, load_config, network_check, versions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", choices=["generator", "victim"], required=True)
    parser.add_argument("--setup", action="store_true")
    args = parser.parse_args()
    cfg = load_config()
    interface = network_check(cfg, args.role, require_confirmation=not args.setup)
    installed = Path("/etc/kappanet/config.yaml")
    result = {
        "interface": interface,
        "config_sha256": digest(ROOT / "config.yaml"),
        "installed_config_sha256": digest(installed) if installed.exists() else None,
        "versions": versions(),
    }
    # Set the timestamp last to make the RTT bound meaningful.
    result["epoch"] = time.time()
    print(json.dumps(result))


if __name__ == "__main__":
    cli_entry(main)
