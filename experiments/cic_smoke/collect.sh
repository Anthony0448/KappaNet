#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ! $1 =~ ^[a-z_][a-z0-9_-]*$ ]]; then
    echo "Usage on Ubuntu: bash collect.sh KALI_USERNAME OUTPUT_DIR" >&2
    exit 2
fi

sender_ip=192.168.64.6
receiver_ip=192.168.64.8
port=18080
peer="$1@$sender_ip"
route=$(ip -4 route get "$sender_ip" from "$receiver_ip")
iface=$(awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<< "$route")
[[ -n $iface && $iface != lo ]] || { echo "No lab capture interface found" >&2; exit 1; }
for tool in tcpdump python3 curl ssh timeout; do
    command -v "$tool" >/dev/null || { echo "Missing Ubuntu command: $tool" >&2; exit 1; }
done
ssh_opts=(-b "$receiver_ip" -o BatchMode=yes -o ConnectTimeout=5)
ssh "${ssh_opts[@]}" "$peer" 'command -v python3 >/dev/null'
sudo -v

mkdir -p "$2"
run=$(mktemp -d "${2%/}/cic_smoke_XXXXXXXX")
run=$(cd "$run" && pwd)
echo "Capture directory: $run" >&2

service_pid=
capture_pid=
cleanup() {
    if [[ -n $capture_pid ]]; then
        kill -TERM "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" 2>/dev/null || true
    fi
    if [[ -n $service_pid ]]; then
        kill -TERM "$service_pid" 2>/dev/null || true
        wait "$service_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The service exposes only a fixed, disposable response file.
mkdir "$run/www"
printf 'KappaNet benign HTTP smoke test\n' > "$run/www/probe.txt"
python3 -u -m http.server "$port" --bind "$receiver_ip" --directory "$run/www" \
    >"$run/http.log" 2>&1 &
service_pid=$!
for attempt in {1..30}; do
    kill -0 "$service_pid" 2>/dev/null || { cat "$run/http.log" >&2; exit 1; }
    grep -q '^Serving HTTP' "$run/http.log" && break
    sleep 0.1
done
grep -q '^Serving HTTP' "$run/http.log"
curl -fsS --noproxy '*' --max-time 2 "http://$receiver_ip:$port/probe.txt" >/dev/null

filter="ip and tcp and host $sender_ip and host $receiver_ip and port $port"
printf 'utc_start=%s\ninterface=%s\nfilter=%s\nprofile=BENIGN\nrequests=12\n' \
    "$(date -u +%FT%TZ)" "$iface" "$filter" > "$run/capture.txt"
sudo -n env LC_ALL=C timeout --preserve-status --signal=INT --kill-after=5s 25s \
    tcpdump -Z "$(id -un)" -p -i "$iface" -s 0 -U -w "$run/traffic.pcap" "$filter" \
    2>"$run/tcpdump.log" &
capture_pid=$!
for attempt in {1..40}; do
    kill -0 "$capture_pid" 2>/dev/null || { cat "$run/tcpdump.log" >&2; exit 1; }
    grep -q 'listening on' "$run/tcpdump.log" && break
    sleep 0.1
done
grep -q 'listening on' "$run/tcpdump.log"

timeout 18s ssh "${ssh_opts[@]}" "$peer" python3 - >"$run/kali_http.log" 2>&1 <<'PY' || {
import http.client
import time
from contextlib import closing

for request_id in range(1, 13):
    with closing(http.client.HTTPConnection(
        "192.168.64.8", 18080, timeout=2, source_address=("192.168.64.6", 0)
    )) as client:
        client.request("GET", f"/probe.txt?id={request_id}", headers={"Connection": "close"})
        response = client.getresponse()
        content = response.read()
        if response.status != 200 or content != b"KappaNet benign HTTP smoke test\n":
            raise SystemExit(f"Unexpected response on request {request_id}: HTTP {response.status}")
        print(f"{time.time():.6f} request={request_id} status={response.status} bytes={len(content)}",
              flush=True)
    time.sleep(0.5)
PY
    cat "$run/kali_http.log" >&2
    exit 1
}

# Let the fixed capture deadline stop tcpdump and flush its statistics.
echo "HTTP requests finished. Waiting for the 25-second capture deadline." >&2
wait "$capture_pid"
capture_pid=
grep -qx '0 packets dropped by kernel' "$run/tcpdump.log" || {
    cat "$run/tcpdump.log" >&2
    exit 1
}
syns=$(tcpdump -nn -r "$run/traffic.pcap" "src host $sender_ip and tcp[13] & 18 = 2" | awk 'END {print NR}')
syn_acks=$(tcpdump -nn -r "$run/traffic.pcap" "src host $receiver_ip and tcp[13] & 18 = 18" | awk 'END {print NR}')
printf 'client_syn_packets=%s\nserver_syn_ack_packets=%s\n' "$syns" "$syn_acks" | tee -a "$run/capture.txt" >&2
if (( syns < 12 || syn_acks < 12 )); then
    echo "Capture is missing expected handshakes. Check $run before scoring." >&2
    exit 1
fi
touch "$run/capture.complete"
(cd "$run" && python3 -m zipfile -c capture.zip traffic.pcap capture.complete capture.txt \
    tcpdump.log kali_http.log http.log)
printf '%s\n' "$run/capture.zip"
