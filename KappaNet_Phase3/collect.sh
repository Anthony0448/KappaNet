#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
user=${1:?Usage: bash collect.sh KALI_USERNAME smoke|development|challenge}
mode=${2:?Choose smoke, development or challenge}
[[ $mode == smoke || $mode == development || $mode == challenge ]]
peer="$user@192.168.64.6"
iface=$(ip route get 192.168.64.6 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
curl -fsS --max-time 3 http://192.168.64.8:8000/ >/dev/null
ssh -o BatchMode=yes "$peer" true
sudo -v
run=$(mktemp -d "$PWD/phase3_${mode}_XXXXXXXX")
splits=(train train train val val test test test)
reps=3
if [[ $mode == smoke ]]; then splits=(smoke); reps=1; fi
if [[ $mode == challenge ]]; then splits=(challenge challenge challenge challenge challenge); reps=4; fi
printf "%s\n" "$mode" > "$run/stage.txt"
for i in "${!splits[@]}"; do
  stem="${splits[i]}_$i"
  seed=$(( (RANDOM << 15) + RANDOM ))
  echo "$stem seed=$seed repeats=$reps" | tee -a "$run/collection.txt"
  # Run tcpdump under a privileged supervisor that always stops it after SSH exits.
  sudo bash -s -- "$iface" "$run/$stem" "$USER" "$peer" "$seed" "$reps" "$PWD/sender.py" "${SSH_AUTH_SOCK:-}" "$mode" <<'ROOT'
set -eu
iface=$1; stem=$2; owner=$3
touch "$stem.pcap"; chmod 644 "$stem.pcap"
LC_ALL=C tcpdump -Z root -U -i "$iface" -w "$stem.pcap" 'src host 192.168.64.6 and dst host 192.168.64.8 and ((tcp dst port 8000 and tcp[13] & 18 = 2) or udp dst port 18001)' 2>"$stem.log" &
pid=$!
trap 'kill -INT "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for n in {1..50}; do grep -q 'listening on' "$stem.log" && break; sleep .1; done
grep -q 'listening on' "$stem.log"
sudo -u "$owner" -H env SSH_AUTH_SOCK="$8" ssh -o BatchMode=yes "$4" "python3 - $5 $6 ${9}" < "$7"
sleep 1
kill -INT "$pid"; wait "$pid"; trap - EXIT
grep -q '^0 packets dropped by kernel' "$stem.log"
ROOT
done
(cd "$run" && python3 -m zipfile -c captures_phase3.zip *.pcap *.log collection.txt stage.txt)
echo "$run/captures_phase3.zip"
