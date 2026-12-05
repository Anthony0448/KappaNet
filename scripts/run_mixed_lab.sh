#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ROLE="${1:?generator or receiver}"
shift
source /etc/os-release
if [[ "$ID" != ubuntu || ( "$VERSION_ID" != 24.04 && "$VERSION_ID" != 26.04 ) ]]; then
  echo 'Ubuntu 24.04 or 26.04 required.' >&2
  exit 1
fi
cd "$ROOT"
if ! command -v tcpdump >/dev/null || ! command -v ip >/dev/null || [[ ! -x .venv/bin/python ]] || ! .venv/bin/python -c 'import asyncssh, pyftpdlib, scapy, yaml' 2>/dev/null; then
  sudo apt-get update
  sudo apt-get install -y python3 python3-venv python3-pip tcpdump iproute2 git
  python3 -m venv .venv
  .venv/bin/python -m pip install --requirement requirements.txt
fi
if [[ "$ROLE" == receiver ]]; then
  sudo install -d -o root -g root -m 0755 /usr/local/lib/kappanet
  sudo install -o root -g root -m 0644 lab/lab_network.py /usr/local/lib/kappanet/lab_network.py
  sudo install -o root -g root -m 0644 scripts/mixed_capture.py /usr/local/lib/kappanet/mixed_capture.py
fi
if [[ "${KAPPANET_ADAPTATION_BATCH:-0}" == 1 ]]; then
  exec .venv/bin/python -m lab.adaptation_collection "$ROLE"
fi
exec .venv/bin/python -m lab.mixed_lab "$ROLE" "$@"
