#!/usr/bin/env python3
"""Record actual local software versions; no VM access."""

import json
import platform
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.common import versions
from lab.extraction import extractor_command

result = versions()
try:
    java_command, installation = extractor_command()
    result["cicflowmeter_java"] = installation
except (ValueError, OSError) as error:
    result["cicflowmeter_java"] = {"error": str(error)}
    java_command = ["java"]
for name, command in {
    "kernel": ["uname", "-a"],
    "java": [java_command[0], "-version"],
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
