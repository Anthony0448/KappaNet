#!/usr/bin/env python3
"""Check original Java flow calculations using deterministic offline packet fixtures."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.cicflowmeter_compatibility import main
from lab.common import cli_entry

if __name__ == "__main__":
    cli_entry(main)
