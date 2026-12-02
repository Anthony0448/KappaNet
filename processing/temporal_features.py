#!/usr/bin/env python3
"""Build all aligned representations; temporal-only records are temporal.csv."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import cli_entry
from lab.windows import main

if __name__ == "__main__":
    cli_entry(main)
