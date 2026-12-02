#!/usr/bin/env python3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.cicids_metadata import main
from lab.common import cli_entry

if __name__ == "__main__":
    cli_entry(main)
