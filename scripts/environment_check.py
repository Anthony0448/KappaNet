#!/usr/bin/env python3
"""Record actual local software versions; no VM access."""

import json
import platform
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import versions

result = versions()
for name, command in {
    "kernel": ["uname", "-a"],
    "tcpdump_libpcap": ["tcpdump", "--version"],
    "dependencies": [sys.executable, "-m", "pip", "check"],
}.items():
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=30)
        result[name] = {
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except OSError as error:
        result[name] = {"error": str(error)}
result["os_release"] = (
    Path("/etc/os-release").read_text() if Path("/etc/os-release").exists() else platform.platform()
)
print(json.dumps(result, indent=2))
