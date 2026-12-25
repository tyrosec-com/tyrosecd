#!/bin/bash
# Cost of the Apache fd-naming ways (inside WSL): tls-apache-perf.sh <none|apr|syscall> [image]
# apr = conn_rec way (uprobes only), syscall = host-wide sys_enter tracepoint (TYROSD_TLS_FORCE_SYSCALL=1).
# Background syscall load: dd bs=1 (2 syscalls per byte) in a separate container, CPU time (user+sys) of dd for a fixed
# count; Apache load: hey against HTTPS. Prints dd CPU seconds, Apache worker CPU ticks, helper CPU.
MODE=$1; IMG=${2:-apa-u24-event}; DUR=${DUR:-15}; N=${N:-3000000}
docker rm -f tn-app tlsh >/dev/null 2>&1
docker network inspect tls-net >/dev/null 2>&1 || docker network create tls-net >/dev/null
docker run -d --name tn-app --network tls-net --network-alias web $IMG >/dev/null
sleep 3
if [ "$MODE" != none ]; then
  E=""; [ "$MODE" = syscall ] && E="-e TYROSD_TLS_FORCE_SYSCALL=1"
  docker run -d --name tlsh --privileged --pid=host $E -v /sys/kernel/btf:/sys/kernel/btf:ro -v tyrosd-tlsa-target:/t:ro ebpf-spike-dev /t/release/tyrosecd tls helper --secs $((DUR+12)) >/dev/null
  sleep 4
fi
WP=$(docker top tn-app -eo pid,args | awk '/apache2|httpd/ && !/grep/{print $1}')
ticks() { s=0; for p in $WP; do set -- $(sed -E 's/^[0-9]+ \(.*\) //' /proc/$p/stat 2>/dev/null) || continue; s=$((s + ${12} + ${13})); done; echo $s; }
t0=$(ticks)
( docker run --rm --network tls-net spike-client hey -z ${DUR}s -c 8 -q 50 https://web/ 2>&1 | grep -E "Requests/sec|Average:" | tr '\n' ' ' > /tmp/hey.out ) &
sleep 2
DD=$(docker run --rm --cpus 1 -v $(pwd)/sysbench.c:/sb.c:ro ebpf-spike-dev sh -c "clang -O1 -o /sb /sb.c && /sb $N" 2>&1)
wait
t1=$(ticks)
echo "mode=$MODE dd[$DD] apache_cpu_ms=$(( (t1-t0)*10 )) hey: $(cat /tmp/hey.out)"
if [ "$MODE" != none ]; then docker wait tlsh >/dev/null; docker logs tlsh 2>&1 | grep '"t":"stats"' | tail -1 | grep -o '"cpu_ms":[0-9]*' | sed 's/^/   helper /'; docker rm tlsh >/dev/null; fi
docker rm -f tn-app >/dev/null 2>&1
