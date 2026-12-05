#!/usr/bin/env bash
set -eu
case "${1:-}" in smoke|ordinary_train|ordinary_val|ordinary_test|burst_test|live_demo) ;; *) echo 'Supply a session name from the guide.' >&2; exit 2;; esac
dir="raw/$1"
mkdir -p "$dir"
iface=$(ip -o route get 192.168.64.6 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')
test -n "$iface"
if [[ -e "$dir/traffic.pcap" ]]; then echo "Recording exists in $dir. Archive the attempt before repeating." >&2; exit 1; fi
exec sudo tcpdump -i "$iface" -p -s 0 -U -w "$dir/traffic.pcap" 'ip and tcp and src host 192.168.64.6 and dst host 192.168.64.8 and dst port 8000'
