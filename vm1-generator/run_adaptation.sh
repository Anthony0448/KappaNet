#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
export KAPPANET_ADAPTATION_BATCH=1
exec bash "$ROOT/scripts/run_mixed_lab.sh" generator
