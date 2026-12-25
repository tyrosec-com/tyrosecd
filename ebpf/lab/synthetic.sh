#!/bin/bash
# LAB ONLY (privileged lab container): all sensor groups + synthetic activity (exec, web-server-like parent, TCP, UDP, memfd,
# module and bpf calls with invalid arguments); prints the status JSON, the trial log and whether programs are left
# the integrity tracepoints need tracefs (a lab container does not have it mounted)
mountpoint -q /sys/kernel/tracing 2>/dev/null || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
BIN=${BIN:-/target/debug/tyrosecd}
SECS=${SECS:-24}
mkdir -p /var/lib/tyrosecd /tmp/lab
rm -f /var/lib/tyrosecd/ebpf-shadow.jsonl /var/lib/tyrosecd/ebpf-off.json
cp /bin/bash /usr/local/bin/php-fpm
( cd /tmp/lab && python3 -m http.server 18080 >/dev/null 2>&1 & echo $! >/tmp/lab/http.pid )
sleep 1
$BIN ebpf run --sensors exec,net,udp,integrity --seconds $SECS >/tmp/lab/out.json 2>/tmp/lab/err.txt &
RUN=$!
sleep 6
# exec activity
for i in 1 2 3 4 5; do /bin/true; /bin/ls / >/dev/null; done
/usr/local/bin/php-fpm -c 'sh -c "id >/dev/null"; true'
cp /bin/true /tmp/lab/payload && /tmp/lab/payload
# tcp
for i in 1 2 3; do curl -s -o /dev/null http://127.0.0.1:18080/; done
# udp (the address is a documentation range, nothing is received)
python3 - <<'PY'
import socket, os, ctypes
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(5):
    s.sendto(b"x", ("203.0.113.9", 9999))
s.sendto(b"x", ("203.0.113.9", 53))
fd = os.memfd_create("lab-memfd")
libc = ctypes.CDLL(None, use_errno=True)
import platform
nr = {"x86_64": (313, 175, 321), "aarch64": (273, 105, 280)}[platform.machine()]   # finit_module, init_module, bpf
libc.syscall(nr[0], -1, b"", 0)          # finit_module(-1) -> EBADF, but the tracepoint fires
libc.syscall(nr[1], b"", 0, b"")         # init_module(NULL...) -> EFAULT/EPERM
attr = ctypes.create_string_buffer(128)
libc.syscall(nr[2], 5, attr, 128)        # bpf(PROG_LOAD, junk) -> EINVAL
libc.syscall(nr[2], 0, attr, 128)        # bpf(MAP_CREATE, junk)
PY
wait $RUN
kill $(cat /tmp/lab/http.pid) 2>/dev/null
cat /tmp/lab/out.json
echo ---- shadow log
cat /var/lib/tyrosecd/ebpf-shadow.jsonl
echo ---- stderr
cat /tmp/lab/err.txt
echo ---- programs left after the run
sleep 1
bpftool prog show 2>/dev/null | grep -cE ' name ty_' || true
