#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo 'Usage: bash replay_native.sh PHASE4_CAPTURE_ZIP NEW_RESULTS_DIRECTORY' >&2
    exit 2
fi
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
    echo 'Run the native replay on an x86-64 Linux runtime.' >&2
    exit 1
fi

here=$(cd "$(dirname "$0")" && pwd)
capture=$(realpath "$1")
output=$(realpath -m "$2")
[[ -f $capture && ! -e $output ]] || { echo 'Expected an existing capture ZIP and new results path.' >&2; exit 1; }
partner="$here/partner"
runtime=$(mktemp -d)
trap 'rm -rf "$runtime"' EXIT

export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
export PATH="$JAVA_HOME/bin:$PATH"
export CICFLOWMETER_JAVA="$JAVA_HOME/bin/java"
export CICFLOWMETER_HOME="$runtime/flowmeter"
export LD_LIBRARY_PATH="$CICFLOWMETER_HOME${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
[[ -x $CICFLOWMETER_JAVA ]] || { echo 'Install openjdk-17-jdk-headless first.' >&2; exit 1; }

upstream="$runtime/upstream"
git init -q "$upstream"
git -C "$upstream" fetch --depth=1 https://github.com/ahlashkari/CICFlowMeter.git \
    98a5ebad0df579cc8b43eedd3421b3ae87699901
git -C "$upstream" checkout -q --detach FETCH_HEAD

python_run=(uv run --no-project --python 3.13 --with-requirements "$here/requirements.txt" --with pyyaml==6.0.4 python)
"${python_run[@]}" "$partner/scripts/setup_cicflowmeter.py" --source "$upstream" \
    --output "$CICFLOWMETER_HOME"
"${python_run[@]}" "$here/native_compare.py" --capture "$capture" --partner "$partner" \
    --mac "$here/mac" --output "$output"
