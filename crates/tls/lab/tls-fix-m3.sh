#!/bin/bash
# Review M3: what do the uprobes cost a process that is NOT the web server but uses the same libssl file?
# An `openssl s_server`/`s_time` pair inside the nginx image (same library file, process names "openssl") with and without the
# helper attached; the helper rejects them by name in the kernel after the trap. usage: tls-fix-m3.sh <binary> [rounds]
BIN=${1:-/tmp/tyrosecd-new}; ROUNDS=${2:-3}
IMG=${IMG:-spike-nginx-u24}
docker rm -f tlsfix-m3 >/dev/null 2>&1
docker run -d --name tlsfix-m3 $IMG >/dev/null; sleep 2
docker exec tlsfix-m3 sh -c 'openssl s_server -accept 4444 -cert /etc/ssl/spike.crt -key /etc/ssl/spike.key -www -quiet >/dev/null 2>&1 &'
sleep 1
for r in $(seq 1 $ROUNDS); do
  for mode in off on; do
    if [ $mode = on ]; then "$BIN" tls helper --secs 16 --batch-ms 20 >/tmp/tlsfix-m3.out 2>&1 & HP=$!; sleep 4; fi
    R=$(docker exec tlsfix-m3 openssl s_time -connect 127.0.0.1:4444 -www / -time 8 -reuse 2>&1 | grep -E "connections in .* real seconds|bytes read")
    echo "round $r helper=$mode: $(echo $R | tr '\n' ' ' | cut -c1-200)"
    if [ $mode = on ]; then
      kill -TERM $HP 2>/dev/null; wait $HP 2>/dev/null
      grep '"t":"stats"' /tmp/tlsfix-m3.out | tail -1 | python3 -c 'import json,sys; s=json.loads(sys.stdin.read()); k=s["kernel"]; print("   kernel: filtered_comm", k["filtered_comm"], "id_rejected", k.get("id_rejected"), "calls", k["tls_calls"])'
    fi
  done
done
docker rm -f tlsfix-m3 >/dev/null 2>&1
rm -f /tmp/tlsfix-m3.out
