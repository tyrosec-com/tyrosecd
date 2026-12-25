#!/bin/bash
# Stability under graceful reload and worker recycling (inside WSL): tls-apache-reload.sh [image with MaxConnectionsPerChild 50]
IMG=${1:-apa-u24-recycle}
docker rm -f tn-apr tlsh >/dev/null 2>&1
docker network inspect tls-net >/dev/null 2>&1 || docker network create tls-net >/dev/null
docker run -d --name tn-apr --network tls-net --network-alias web $IMG >/dev/null; sleep 3
docker run -d --name tlsh --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro -v tyrosd-tlsa-target:/t:ro ebpf-spike-dev /t/release/tyrosecd tls helper --secs 40 >/dev/null; sleep 4
( for i in 1 2 3; do sleep 4; docker exec tn-apr apache2ctl -k graceful >/dev/null 2>&1; done ) &
docker run --rm --network tls-net spike-client hey -n 4000 -c 10 -disable-keepalive -m POST -d "q=1 union select 1,2" https://web/post 2>&1 | grep -E "Requests/sec|\[[0-9]{3}\]|Error|error" | head -5
wait
echo "apache pids: $(docker top tn-apr -eo pid,args | grep -c apache2) ; error log tail:"; docker exec tn-apr tail -n 5 /var/log/apache2/error.log
docker wait tlsh >/dev/null
docker logs tlsh 2>&1 | grep '"t":"stats"' | tail -1 | grep -o '"apr_ok":[0-9]*\|"apr_bad":[0-9]*\|"fd_miss":[0-9]*\|"tls_events":[0-9]*\|"tls_dropped_events":[0-9]*\|"tls_conns_seen":[0-9]*\|"tls_gap_conns":[0-9]*\|"tls_reqs_parsed":[0-9]*\|"tls_reqs_skipped_budget":[0-9]*\|"cpu_ms":[0-9]*' | tr '\n' ' '; echo
docker logs tlsh 2>&1 | grep -c '"t":"error"\|"t":"disabled"\|"t":"stop"'
docker rm -f tn-apr tlsh >/dev/null 2>&1
