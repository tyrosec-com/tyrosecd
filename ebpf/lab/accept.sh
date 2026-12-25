#!/bin/bash
# LAB ONLY (privileged lab container): the accept sensor with a real server. A wrong register offset (x86: ax) would give a wrong or
# no accept event; the check wants: comm of the server, peer 127.0.0.1, service port. Prints ACCEPT_PRESENT_AND_CORRECT True/False.
# Exit code 0 = correct.
# the integrity tracepoints need tracefs (a lab container does not have it mounted)
mountpoint -q /sys/kernel/tracing 2>/dev/null || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
BIN=${BIN:-/target/debug/tyrosecd}
mkdir -p /var/lib/tyrosecd /tmp/lab; rm -f /var/lib/tyrosecd/ebpf-off.json
( cd /tmp/lab && python3 -m http.server 18555 --bind 127.0.0.1 >/dev/null 2>&1 & echo $! >/tmp/lab/h.pid )
sleep 1
$BIN ebpf run --sensors net --seconds 14 >/tmp/lab/acc.json 2>/tmp/lab/acc.err &
R=$!
sleep 6
for i in 1 2 3 4; do curl -s -o /dev/null http://127.0.0.1:18555/; done
wait $R
kill $(cat /tmp/lab/h.pid)
python3 - <<'PY'
import json
d=json.load(open('/tmp/lab/acc.json'))
fl=[f for f in d["flows"]["top"] if f["port"]==18555]
print("FLOWS on 18555:", fl)
print("accepts:", d["events"].get("accept"), "connects:", d["events"].get("connect"))
ok_acc=any(f["accept"] and f["comm"].startswith("python") and f["dst"]=="127.0.0.1" and f["count"]>=1 for f in fl)
ok_con=any((not f["accept"]) and f["comm"]=="curl" and f["count"]==4 for f in fl)
print("ACCEPT_PRESENT_AND_CORRECT", ok_acc, "CONNECT_PRESENT", ok_con)
import sys; sys.exit(0 if ok_acc else 1)
PY
