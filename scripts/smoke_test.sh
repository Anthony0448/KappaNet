#!/usr/bin/env bash
# Real two-VM smoke test. Never run automatically in a local unit test.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="$ROOT/.venv/bin:$PATH"
ID="smoke_$(date -u +%Y%m%dT%H%M%S)_$$"
python controller/experiment_controller.py run benign --experiment-id "$ID"
python processing/extract_features.py --input "data/pcaps/benign_$ID.pcap" --output "data/features/$ID"
mkdir -p "data/manifests/smoke_$ID"
cp "data/manifests/$ID.json" "data/manifests/smoke_$ID/"
python processing/build_dataset.py --features "data/features/$ID" --manifests "data/manifests/smoke_$ID" \
  --output "data/processed/smoke_$ID.csv"
echo "VM smoke passed: data/processed/smoke_$ID.csv (no classifier trained from one class)."
