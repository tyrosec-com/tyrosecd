#!/bin/bash
# Load measurement of the eBPF sensors. LAB ONLY (privileged lab container): CPU and memory of the helper and of the agent
# side, loss, rate limit - at several rates. Prints one line per run (key=value), so that results can be compared.
#   BIN default /target/release/tyrosecd (build with cargo build --release -p tyrosd-cli --features ebpf, after sh ebpf/build.sh)
# the integrity tracepoints need tracefs (a lab container does not have it mounted)
mountpoint -q /sys/kernel/tracing 2>/dev/null || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
BIN=${BIN:-/target/release/tyrosecd}
D=/var/lib/tyrosecd
mkdir -p $D /tmp/lab
[ -x /tmp/lab/execgen ] || gcc -O2 -static -o /tmp/lab/execgen /w/ebpf/lab/execgen.c
nproc_=$(nproc)
j() { python3 - "$@" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
k=d.get('kernel_counters',{})
tot=lambda f: sum(v[f] for v in k.values()) if k else 0
h=d.get('helper',{})
print("state=%s helper_cpu_ms=%s helper_rss_kb=%s agent_cpu_ms=%s agent_rss_kb=%s run_s=%s ok=%s ring_full=%s rate_limited=%s forwarded=%s parsed=%s events=%s" % (
  d.get('state'), h.get('cpu_ms'), h.get('rss_kb'), d.get('agent_cpu_ms'), d.get('agent_rss_kb'), d.get('run_seconds'),
  tot('ok'), tot('ring_full'), tot('rate_limited'), h.get('forwarded'), d.get('parsed'), json.dumps(d.get('events',{}),sort_keys=True)))
PY
}
run_with() { # name sensors load-command
  rm -f $D/ebpf-off.json $D/ebpf-shadow.jsonl
  $BIN ebpf run --sensors "$2" --seconds 14 >/tmp/lab/m.json 2>/dev/null &
  local RUN=$!
  sleep 4
  eval "$3"
  wait $RUN
  echo "RUN name=$1 sensors=$2 cpus=$nproc_ $(j /tmp/lab/m.json)"
}
cat > /tmp/lab/netgen.py <<'PY'
import socket, sys, time
mode, secs = sys.argv[1], float(sys.argv[2])
t0 = time.time(); n = 0
if mode == "tcp":
    while time.time() - t0 < secs:
        s = socket.socket(); s.settimeout(1)
        try:
            s.connect(("127.0.0.1", 18080)); s.send(b"GET / HTTP/1.0\r\n\r\n"); s.recv(100)
        except Exception: pass
        s.close(); n += 1
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    while time.time() - t0 < secs:
        for i in range(100):
            s.sendto(b"x", ("203.0.113.9", 9999 + (n % 7)))
            n += 1
print("netgen %s: %d in %.1fs = %.0f/s" % (mode, n, time.time() - t0, n / (time.time() - t0)))
PY
( cd /tmp/lab && python3 -m http.server 18080 >/dev/null 2>&1 & echo $! >/tmp/lab/http.pid )
sleep 1
echo "--- idle control (sensors on, no load)"
run_with idle exec,net,udp,integrity "sleep 6"
for R in 1000 5000 0; do
  echo "--- exec rate $R (0 = maximum): generator alone, then with sensors"
  /tmp/lab/execgen $R 6 8
  run_with exec_$R exec "/tmp/lab/execgen $R 6 8"
done
echo "--- all sensors with exec storm 5000/s"
run_with all_exec5000 exec,net,udp,integrity "/tmp/lab/execgen 5000 6 8"
echo "--- TCP connects (max rate, loopback)"
python3 /tmp/lab/netgen.py tcp 4
run_with tcp net "python3 /tmp/lab/netgen.py tcp 6"
echo "--- UDP sends (max rate)"
python3 /tmp/lab/netgen.py udp 4
run_with udp udp "python3 /tmp/lab/netgen.py udp 6"
kill $(cat /tmp/lab/http.pid) 2>/dev/null
