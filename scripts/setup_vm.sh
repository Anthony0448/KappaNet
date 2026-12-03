#!/usr/bin/env bash
# Invoked by role-specific wrappers. Package installation requires temporary internet.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ROLE="${1:?generator or victim}"
MODE="${2:---install}"
if [[ "$ROLE" != generator && "$ROLE" != victim ]]; then exit 2; fi
if [[ "$MODE" != --install && "$MODE" != --configure && "$MODE" != --check ]]; then
  echo "Usage: setup.sh [--install|--configure|--check]" >&2; exit 2
fi
# shellcheck source=/dev/null
source /etc/os-release
if [[ "$ID" != ubuntu || "$VERSION_ID" != 26.04 ]]; then
  echo "Ubuntu 26.04 LTS required; use the 26.04.1 installation image." >&2; exit 1
fi
cd "$ROOT"
if [[ "$MODE" == --install ]]; then
  sudo apt-get update
  sudo apt-get install -y python3 python3-venv python3-pip python3-yaml iproute2 \
    iputils-ping curl ca-certificates openssh-client tcpdump
  python3 -m venv "$ROOT/.venv"
  "$ROOT/.venv/bin/python" -m pip install --requirement "$ROOT/requirements.txt"
  mkdir -p data/{pcaps,manifests,features,processed} models results runtime
  echo "Offline extraction uses original Java CICFlowMeter; see docs/cicflowmeter.md for its separate install."
fi
if [[ "$MODE" != --check ]]; then
  if [[ "$ROLE" == victim ]]; then
    LAB_USER="$(id -un)"
    LAB_GROUP="$(id -gn "$LAB_USER")"
    sudo install -d -o root -g root -m 0755 /etc/kappanet /usr/local/lib/kappanet/lab
    sudo install -d -o root -g "$LAB_GROUP" -m 2750 /var/lib/kappanet/captures
    sudo install -o root -g root -m 0644 config.yaml /etc/kappanet/config.yaml
    for file in __init__.py common.py capture.py pcap.py; do
      sudo install -o root -g root -m 0644 "lab/$file" "/usr/local/lib/kappanet/lab/$file"
    done
    sudo install -o root -g root -m 0644 scripts/capture_admin.py /usr/local/lib/kappanet/capture_admin.py
    sudo install -o root -g root -m 0755 scripts/kappanet-capture /usr/local/sbin/kappanet-capture
    echo "Capture helper installed. Manual capture uses interactive sudo; no SSH required."
    echo "Configure SSH key access and lab-only ListenAddress using docs/vm_setup.md."
  fi
fi
if [[ "$MODE" == --install ]]; then
  echo "Dependencies installed. Disconnect temporary NAT, verify host-only isolation,"
  echo "update config.yaml on BOTH VMs, then run setup.sh --configure."
  exit 0
fi
"$ROOT/.venv/bin/python" scripts/preflight.py --role "$ROLE" --setup
PEER="$("$ROOT/.venv/bin/python" -c 'import sys; from lab.common import load_config; c=load_config(); print(c["lab"]["victim_ip" if sys.argv[1]=="generator" else "generator_ip"])' "$ROLE")"
ping -n -c 1 -W 2 "$PEER"
echo "OS, interface, routes, forwarding and peer connectivity checked."
echo "Experiment preflight additionally requires isolation_confirmed: true."
