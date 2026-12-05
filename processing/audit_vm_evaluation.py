#!/usr/bin/env python3
"""Audit a completed VM results ZIP against locally trusted frozen models/training data."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.common import cli_entry
from lab.vm_diagnostics import main

if __name__ == "__main__":
    cli_entry(main)
