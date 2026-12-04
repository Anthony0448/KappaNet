#!/usr/bin/env python3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import cli_entry
from lab.vm_evaluation import evaluate_main

if __name__ == "__main__":
    cli_entry(evaluate_main)
