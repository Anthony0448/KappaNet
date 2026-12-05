#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! -f $1/capture.complete || ! -s $1/traffic.pcap ]]; then
    echo "Usage: bash score.sh COMPLETED_CAPTURE_DIR" >&2
    exit 2
fi
run=$(cd "$1" && pwd)
cd "$(dirname "$0")"
package=$PWD
flowmeter="$package/.flowmeter"
command -v uv >/dev/null || { echo 'Missing scoring tool: uv' >&2; exit 1; }
[[ -f $flowmeter/ready ]] || { echo 'First run bash setup_flowmeter.sh on x86-64 Linux.' >&2; exit 1; }
for task in binary multiclass; do
    [[ -s models/cicids_closedset_$task/model.joblib ]] || {
        echo 'Use the smoke-test package containing both saved models.' >&2
        exit 1
    }
done

result=$(mktemp -d "$run/scored_XXXXXXXX")
echo "Scoring directory: $result"
cp "$flowmeter/ready" "$result/extractor_commit.txt"
if ! (cd "$result" && LD_LIBRARY_PATH="$flowmeter/native" "$flowmeter/jdk/bin/java" \
        -Djava.awt.headless=true "-Djava.library.path=$flowmeter/native" \
        -cp "$flowmeter/flowmeter.jar" cic.cs.unb.ca.ifm.Cmd "$run/traffic.pcap" "$result") \
        >"$result/flowmeter.log" 2>&1; then
    cat "$result/flowmeter.log" >&2
    exit 1
fi
shopt -s nullglob
csv_files=("$result/"*.csv)
if (( ${#csv_files[@]} != 1 )) || [[ ! -s ${csv_files[0]} ]]; then
    echo "Expected one nonempty CICFlowMeter CSV. See $result/flowmeter.log" >&2
    exit 1
fi
uv run --no-project --python 3.13 --with-requirements requirements.txt \
    python "$package/score.py" "${csv_files[0]}" "$result"
