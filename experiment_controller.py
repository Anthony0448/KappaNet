#!/usr/bin/env python3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab.common import cli_entry
from lab.controller import main

if __name__ == "__main__":
    cli_entry(main)
