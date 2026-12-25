#!/bin/bash
# Fork/exit storm against the running sensors (review M3). LAB ONLY (privileged lab container).
#   BIN default /target/release/tyrosecd
# Prints: exits counted in the kernel, exec events seen (a few real execs run during the storm), ring_full, rate_limited,
# helper CPU, agent busy time, state (must stay `running`, never `paused`/`auto_off`).
BIN=${BIN:-/target/release/tyrosecd}
D=/var/lib/tyrosecd
mkdir -p $D /tmp/lab
gcc -O2 -static -o /tmp/lab/forkstorm /w/ebpf/lab/forkstorm.c
[ -x /tmp/lab/execgen ] || gcc -O2 -static -o /tmp/lab/execgen /w/ebpf/lab/execgen.c
rm -f $D/ebpf-off.json $D/ebpf-shadow.jsonl
$BIN ebpf run --sensors exec --seconds 16 >/tmp/lab/f.json 2>/dev/null &
RUN=$!
sleep 4
/tmp/lab/execgen 200 5 2 >/tmp/lab/g.txt &
/tmp/lab/forkstorm 5 4 >/tmp/lab/fs.txt
wait $RUN
echo "forkstorm children (forks each): $(tr '\n' ' ' < /tmp/lab/fs.txt)  execgen: $(cat /tmp/lab/g.txt)"
python3 - <<'PY'
import json
d = json.load(open('/tmp/lab/f.json'))
k = d.get('kernel_counters', {}).get('exec', {})
print("state=%s exits_counted=%s exec_ok=%s ring_full=%s rate_limited=%s helper=%s agent=%s events=%s" % (
  d.get('state'), d.get('exits_counted'), k.get('ok'), k.get('ring_full'), k.get('rate_limited'), json.dumps(d.get('helper')), json.dumps(d.get('agent')), json.dumps(d.get('events'), sort_keys=True)))
PY
