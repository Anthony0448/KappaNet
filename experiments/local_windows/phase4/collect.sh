#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ $# -lt 2 || $# -gt 3 || ! $1 =~ ^[a-z_][a-z0-9_-]*$ ]]; then
    echo 'Usage on Ubuntu: bash collect.sh KALI_USERNAME smoke|development|challenge [OUTPUT_DIR]' >&2
    exit 2
fi
kali_user=$1
stage=$2
output=${3:-"$HOME/KappaNet_Phase4_runs"}
case "$stage" in smoke|development|challenge) ;; *) echo "Unknown stage: $stage" >&2; exit 2 ;; esac
for tool in ip ssh python3 tcpdump curl sudo timeout; do
    command -v "$tool" >/dev/null || { echo "Missing Ubuntu command: $tool" >&2; exit 1; }
done
peer="$kali_user@192.168.64.6"
route=$(ip -4 route get 192.168.64.6 from 192.168.64.8)
iface=$(awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}' <<< "$route")
[[ -n $iface && $iface != lo ]] || { echo 'Private VM interface was not found' >&2; exit 1; }
ssh -b 192.168.64.8 -o BatchMode=yes -o ConnectTimeout=5 "$peer" 'python3 --version'
sudo -v
mkdir -p "$output"
run=$(mktemp -d "${output%/}/phase4_${stage}_XXXXXXXX")
run=$(cd "$run" && pwd)
echo "Run directory: $run" >&2
{
    printf 'stage=%s\nutc_start=%s\nroute=%s\ninterface=%s\nubuntu_user=%s\nkali_user=%s\n' \
        "$stage" "$(date -u +%FT%TZ)" "$route" "$iface" "$(id -un)" "$kali_user"
    uname -a
    cat /etc/os-release
    tcpdump --version
    ssh -b 192.168.64.8 -o BatchMode=yes -o ConnectTimeout=5 "$peer" 'uname -a; cat /etc/os-release'
} >"$run/environment.txt" 2>&1
python3 "$here/plan.py" "$stage" "$run" >"$run/sessions.txt"

python3 "$here/service.py" >"$run/service.log" 2>&1 &
service_pid=$!
cleanup() {
    kill -TERM "$service_pid" 2>/dev/null || true
    wait "$service_pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for attempt in {1..40}; do
    kill -0 "$service_pid" 2>/dev/null || { cat "$run/service.log" >&2; exit 1; }
    grep -q '^Listening on' "$run/service.log" && break
    sleep 0.1
done
grep -q '^Listening on' "$run/service.log"
curl -fsS --noproxy '*' --max-time 2 http://192.168.64.8:8000/probe >/dev/null

while IFS= read -r session; do
    echo "Collecting $session" >&2
    stem="$run/$session"
    # SSH runs as the Ubuntu login so existing keys and ssh-agent work.
    sudo bash -s -- "$iface" "$stem" "$(id -un)" "$peer" "$here/sender.py" "${SSH_AUTH_SOCK:-}" <<'ROOT'
set -euo pipefail
iface=$1
stem=$2
owner=$3
peer=$4
sender=$5
agent=$6
umask 022
filter='ip and ((tcp port 8000 and host 192.168.64.6 and host 192.168.64.8) or (udp and src host 192.168.64.6 and dst host 192.168.64.8 and dst port 18001))'
LC_ALL=C tcpdump --immediate-mode -Z "$owner" -p -i "$iface" -s 0 -U -w "$stem.pcap" "$filter" 2>"$stem.tcpdump.log" &
capture=$!
stop_capture() {
    kill -INT "$capture" 2>/dev/null || true
    wait "$capture" 2>/dev/null || true
}
trap stop_capture EXIT
for attempt in {1..50}; do
    kill -0 "$capture" 2>/dev/null || { cat "$stem.tcpdump.log" >&2; exit 1; }
    grep -q 'listening on' "$stem.tcpdump.log" && break
    sleep 0.1
done
grep -q 'listening on' "$stem.tcpdump.log"
encoded=$(base64 -w0 <"$stem.schedule.json")
if ! timeout 290s sudo -u "$owner" -H env SSH_AUTH_SOCK="$agent" ssh \
    -b 192.168.64.8 -o BatchMode=yes -o ConnectTimeout=5 "$peer" python3 - "$encoded" \
    <"$sender" >"$stem.sender.jsonl" 2>"$stem.sender.err.log"; then
    cat "$stem.sender.err.log" >&2
    exit 1
fi
sleep 1
kill -INT "$capture"
wait "$capture"
trap - EXIT
ROOT
    if ! python3 "$here/extract.py" "$run" "$session" >"$stem.validation.json"; then
        echo "Validation failed for $session. Raw files are in $run" >&2
        exit 1
    fi
    cat "$stem.validation.json"
done <"$run/sessions.txt"

cleanup
trap - EXIT
python3 "$here/archive.py" "$stage" "$run"
