#!/bin/bash
# Comparison run of the kernel sensor with the proc connector (live mode, review M5). LAB ONLY (privileged lab container).
# The binary needs the feature `lab` (it then starts the real proc connector next to the sensors when
# TYROSD_EBPF_LAB_CONNECTOR=1). Short-lived programs (execgen: fork + execve /bin/true "-x argument-eins") are started at
# several rates, once in shadow mode and once in live mode; the output shows
#   exec_compare: both / new_only / old_only / argv_gain / used / late   (kernel sensor against the proc connector)
#   lab_proctable: what the process table holds for the generator's programs (gone entries filled with command line?)
#   BIN default /target/debug/tyrosecd
BIN=${BIN:-/target/debug/tyrosecd}
D=/var/lib/tyrosecd
mkdir -p $D /tmp/lab
[ -x /tmp/lab/execgen ] || gcc -O2 -static -o /tmp/lab/execgen /w/ebpf/lab/execgen.c
run() { # name rate mode-flag
  rm -f $D/ebpf-off.json $D/ebpf-shadow.jsonl
  TYROSD_EBPF_LAB_CONNECTOR=1 $BIN ebpf run --sensors exec --seconds 14 $3 >/tmp/lab/c.json 2>/dev/null &
  local RUN=$!
  sleep 4
  /tmp/lab/execgen "$2" 6 4 >/tmp/lab/g.txt
  wait $RUN
  echo "RUN $1 rate=$2 flags=[$3] generator: $(cat /tmp/lab/g.txt)"
  python3 - <<'PY'
import json
d = json.load(open('/tmp/lab/c.json'))
print("  state=%s exec_compare=%s" % (d.get('state'), json.dumps(d.get('exec_compare'))))
print("  lab_proctable=%s" % json.dumps(d.get('lab_proctable'), sort_keys=True))
print("  kernel exec=%s agent=%s" % (json.dumps(d.get('kernel_counters', {}).get('exec')), json.dumps(d.get('agent'))))
PY
}
run shadow 300 ""
run live 300 "--live"
run shadow 3000 ""
run live 3000 "--live"
run live 12000 "--live"
