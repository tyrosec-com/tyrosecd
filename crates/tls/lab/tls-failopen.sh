#!/bin/bash
# Fail-open and robustness tests (inside WSL). usage: tls-failopen.sh <reload|kill|classify>
T=${1:-reload}
IMG=${IMG:-spike-nginx-u24}
BIN=${BIN:-/t/release/tyrosecd}
docker network inspect tls-net >/dev/null 2>&1 || docker network create tls-net >/dev/null
HELPER="docker run -d --name tlsh --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro -v /sys/kernel/tracing:/sys/kernel/tracing -v tyrosd-tls-target:/t:ro ebpf-spike-dev"
case $T in
reload)
  docker rm -f tn-fo tlsh >/dev/null 2>&1
  docker run -d --name tn-fo --network tls-net --network-alias web $IMG >/dev/null; sleep 2
  [ -z "$NOHELPER" ] && $HELPER $BIN tls helper --secs 34 >/dev/null; sleep 3
  ( docker run --rm --network tls-net spike-client hey -z 24s -c 10 -q 100 -m POST -d "a=1&b=union select 1,2" https://web/post > /tmp/hey-fo.txt 2>&1 ) &
  sleep 5;  docker exec tn-fo nginx -s reload; echo "t=5 reload"
  sleep 4;  docker exec tn-fo nginx -s reload; echo "t=9 reload"
  sleep 4;  docker exec tn-fo nginx -s reload; echo "t=13 reload"
  sleep 3;  W=$(docker top tn-fo -eo pid,args | awk '/worker/{print $1; exit}'); kill -9 $W; echo "t=16 kill -9 worker $W"
  wait
  echo "--- hey:"; grep -E "Requests/sec|^  \[[0-9]{3}\]|Error|error|dial|EOF" /tmp/hey-fo.txt | head
  docker wait tlsh >/dev/null
  docker logs tlsh 2>&1 | grep -E '"t":"(stats|stop|attach)"' | tail -4 | cut -c1-1200
  docker rm -f tlsh tn-fo >/dev/null 2>&1
  ;;
kill)
  docker rm -f tn-fo tlsh >/dev/null 2>&1
  docker run -d --name tn-fo --network tls-net --network-alias web $IMG >/dev/null; sleep 2
  $HELPER $BIN tls helper --secs 120 >/dev/null; sleep 4
  echo "--- helper running: probes (bpftool prog) / uprobe events"
  docker exec tlsh sh -c 'bpftool prog show 2>/dev/null | grep -c tyrosec_; cat /sys/kernel/tracing/uprobe_events 2>/dev/null | wc -l'
  ( docker run --rm --network tls-net spike-client hey -z 10s -c 10 -q 100 https://web/ > /tmp/hey-k.txt 2>&1 ) &
  sleep 3; docker kill -s KILL tlsh >/dev/null; echo "t=3 helper SIGKILL"; sleep 1
  echo "--- after SIGKILL: tyrosec programs / uprobe events (expected 0 / 0)"
  docker run --rm --privileged -v /sys/kernel/tracing:/sys/kernel/tracing ebpf-spike-dev sh -c 'bpftool prog show 2>/dev/null | grep -c tyrosec_; cat /sys/kernel/tracing/uprobe_events | wc -l'
  wait
  echo "--- hey (the helper died in the middle of it):"; grep -E "Requests/sec|\[[0-9]+\]|Error|error" /tmp/hey-k.txt | head -4
  echo "--- nginx still answers:"; docker run --rm --network tls-net spike-client curl -sk -o /dev/null -w "%{http_code}\n" https://web/
  docker rm -f tlsh tn-fo >/dev/null 2>&1
  ;;
classify)
  docker rm -f tn-st tn-go tlsh >/dev/null 2>&1
  # a static program and a Go program, both named nginx (the program name is what the scan looks at)
  docker run -d --name tn-st busybox:musl sh -c 'cp /bin/busybox /tmp/nginx && exec -a busybox /tmp/nginx sleep 600' >/dev/null
  docker run -d --name tn-go caddy:2-alpine sh -c 'cp /usr/bin/caddy /tmp/nginx && exec /tmp/nginx file-server --listen :8443' >/dev/null
  docker run -d --name tn-fo --network tls-net --network-alias web $IMG >/dev/null
  sleep 4
  docker run --rm --privileged --pid=host -v tyrosd-tls-target:/t:ro ebpf-spike-dev $BIN tls scan
  docker rm -f tn-st tn-go tn-fo >/dev/null 2>&1
  ;;
esac
