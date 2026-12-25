#!/bin/bash
# Overhead measurement (inside WSL): tls-perf.sh <none|helper> <conns> <qps per conn> <GET|POST1k|POST16k> [image] [extra helper args]
# nginx worker CPU (ticks from /proc), latency (hey), helper CPU/RSS/loss (last stats line).
MODE=$1; C=$2; Q=$3; M=${4:-GET}; IMG=${5:-spike-nginx-u24}; EXTRA=${6:-}
DUR=${DUR:-20}
NAME=tn-perf
docker rm -f $NAME tlsh >/dev/null 2>&1
docker network inspect tls-net >/dev/null 2>&1 || docker network create tls-net >/dev/null
docker run -d --name $NAME --network tls-net --network-alias web $IMG >/dev/null
sleep 2
if [ "$MODE" = helper ]; then
  docker run -d --name tlsh --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro -v tyrosd-tls-target:/t:ro ebpf-spike-dev \
    /t/release/tyrosecd tls helper --secs $((DUR+14)) $EXTRA >/dev/null
  sleep 3
fi
WP=$(docker top $NAME -eo pid,args | awk '/worker/{print $1}')
ticks() { s=0; for p in $WP; do set -- $(sed -E 's/^[0-9]+ \(.*\) //' /proc/$p/stat); s=$((s + ${12} + ${13})); done; echo $s; }
t0=$(ticks)
case $M in
  POST1k) ARGS="-m POST -d $(head -c 1024 /dev/zero | tr '\0' A) https://web/post";;
  POST16k) ARGS="-m POST -d $(head -c 16384 /dev/zero | tr '\0' A) https://web/post";;
  *) ARGS="https://web/";;
esac
OUT=$(docker run --rm --network tls-net spike-client hey -z ${DUR}s -c $C -q $Q $ARGS 2>&1)
t1=$(ticks)
echo "run $MODE c=$C q=$Q rate=$((C*Q)) $M  nginx_cpu_ms=$(( (t1-t0)*10 )) (=$(( (t1-t0)*10*100/(DUR*1000) ))% of one core)"
echo "$OUT" | grep -E "Requests/sec|Average:|  50% in|  99% in|Slowest|^  \[[0-9]{3}\]|Error|error" | sed 's/^ */   /' | head -8
if [ "$MODE" = helper ]; then
  docker wait tlsh >/dev/null
  docker logs tlsh 2>&1 | grep '"t":"stats"' | tail -1 | sed -E 's/.*"cpu_ms":([0-9]+).*"held":([0-9]+).*"rss_kb":([0-9]+).*/   helper: cpu_ms=\1 rss_kb=\3 held=\2/' | head -2
  docker logs tlsh 2>&1 | grep '"t":"stats"' | tail -1 | cut -c1-900
  docker rm tlsh >/dev/null
fi
docker rm -f $NAME >/dev/null 2>&1
