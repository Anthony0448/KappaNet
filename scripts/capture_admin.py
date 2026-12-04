"""Installed root-owned bootstrap; Python -I excludes user imports and environment paths."""

import sys

sys.path.insert(0, "/usr/local/lib/kappanet")
from lab.capture import main
from lab.common import cli_entry

if __name__ == "__main__":
    cli_entry(main)
