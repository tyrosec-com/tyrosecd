#!/bin/bash
# Fail-open tests of the eBPF sensors. LAB ONLY: run inside a privileged lab container (WSL/DGX), never on a server.
#   BIN  = agent binary built with --features lab (for the verifier test), default /target/debug/tyrosecd
#   OBJ  = directory of the BPF objects (obj/<arch>), default /w/ebpf/obj/$(uname -m)
# Every check prints PASS or FAIL; the exit code is the number of failures.
# the integrity tracepoints need tracefs (a lab container does not have it mounted)
mountpoint -q /sys/kernel/tracing 2>/dev/null || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
BIN=${BIN:-/target/debug/tyrosecd}
OBJ=${OBJ:-/w/ebpf/obj/$(uname -m)}
D=/var/lib/tyrosecd
mkdir -p $D /tmp/lab
FAILS=0
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; FAILS=$((FAILS+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# programs of OUR helper only: their names all start with ty_ (the lab host is shared with other BPF work)
progs() { bpftool prog show 2>/dev/null | grep -cE ' name ty_(exec|exit|state|accept|udp4|udp6|initmod|finitmod|delmod|bpf|memfd) '; }
helper_pid() { pgrep -f 'tyrosecd ebpf-worker' | head -1; }
reset() { pkill -9 -f 'tyrosecd ebpf run' 2>/dev/null; pkill -9 -f 'tyrosecd ebpf-worker' 2>/dev/null; rm -f $D/ebpf-off.json $D/ebpf.json $D/ebpf.disable; sleep 0.5; }
reset

echo "== T1 helper killed with SIGKILL: programs gone at once, helper restarted, agent keeps running"
$BIN ebpf run --sensors exec --seconds 16 >/tmp/lab/t1.json 2>/tmp/lab/t1.err &
RUN=$!
sleep 4
check "T1 programs loaded while running" "[ $(progs) -ge 2 ]"
HP=$(helper_pid); kill -9 $HP; sleep 1
check "T1 programs gone 1 s after kill -9 of the helper" "[ $(progs) -eq 0 ]"
sleep 9
check "T1 helper restarted" "[ -n \"$(helper_pid)\" ] && [ \"$(helper_pid)\" != \"$HP\" ]"
wait $RUN
check "T1 status shows restarts >= 1" "grep -q '\"restarts\": [1-9]' /tmp/lab/t1.json"
check "T1 run ended normally" "[ -s /tmp/lab/t1.json ]"
reset

echo "== T2 agent killed with SIGKILL: helper and programs gone"
$BIN ebpf run --sensors exec,net --seconds 60 >/dev/null 2>&1 &
RUN=$!
sleep 4
check "T2 programs loaded" "[ $(progs) -ge 3 ]"
kill -9 $RUN; sleep 1.5
check "T2 helper gone after the agent was killed" "[ -z \"$(helper_pid)\" ]"
check "T2 no program left in the kernel" "[ $(progs) -eq 0 ]"
reset

echo "== T3 helper stopped (SIGSTOP): watchdog notices after 20 s"
$BIN ebpf run --sensors exec --seconds 34 >/tmp/lab/t3.json 2>/tmp/lab/t3.err &
RUN=$!
sleep 4
HP=$(helper_pid); kill -STOP $HP
sleep 29
check "T3 helper was replaced" "[ \"$(helper_pid)\" != \"$HP\" ]"
wait $RUN
check "T3 restarts counted" "grep -q '\"restarts\": [1-9]' /tmp/lab/t3.json"
kill -9 $HP 2>/dev/null
reset

echo "== T4 verifier rejects the object (lab object): sensors switched off, agent unharmed"
TYROSD_EBPF_TUNE="{\"inject\":\"obj:$OBJ/bad.bpf.o\"}" $BIN ebpf run --sensors exec --seconds 8 >/tmp/lab/t4.json 2>/tmp/lab/t4.err
check "T4 run returned normally" "[ $? -eq 0 ]"
check "T4 state auto_off with load_rejected" "grep -q 'load_rejected' /tmp/lab/t4.json && grep -q auto_off /tmp/lab/t4.json"
check "T4 switch-off persisted for this kernel" "grep -q load_rejected $D/ebpf-off.json"
check "T4 no program in the kernel" "[ $(progs) -eq 0 ]"
$BIN ebpf enable --mode on >/dev/null 2>&1
check "T4 status explains why it does not start" "$BIN ebpf status | grep -q auto_off"
$BIN ebpf reset >/dev/null 2>&1; $BIN ebpf disable >/dev/null 2>&1
check "T4 reset clears the switch-off" "[ ! -e $D/ebpf-off.json ]"
reset

echo "== T5 kernel without BTF: helper ends with no_btf"
mount -t tmpfs none /sys/kernel/btf 2>/dev/null
OUT=$($BIN ebpf-worker --config '{"sensors":["exec"],"ring_kb":512,"limits":[2000,500,500,200],"udp_interval_s":10,"busy_ms":20,"idle_ms":100,"selftest":true,"parent_pid":0,"stats_s":5}' 2>&1 | strings | head -3)
RC=${PIPESTATUS[0]}
umount /sys/kernel/btf 2>/dev/null
check "T5 reason no_btf reported" "echo \"$OUT\" | grep -q no_btf"
check "T5 no program left" "[ $(progs) -eq 0 ]"

echo "== T6 ring buffer overflow (64 KiB ring, reader asleep): losses counted, agent stable"
[ -x /tmp/lab/execgen ] || gcc -O2 -static -o /tmp/lab/execgen /w/ebpf/lab/execgen.c
TYROSD_EBPF_TUNE='{"ring_kb":64,"busy_ms":1000,"idle_ms":1000,"limits":[1000000,1000,1000,1000]}' $BIN ebpf run --sensors exec --seconds 12 >/tmp/lab/t6.json 2>/tmp/lab/t6.err &
RUN=$!
sleep 4
/tmp/lab/execgen 0 5 8
wait $RUN
check "T6 ring_full counted" "python3 -c \"import json;d=json.load(open('/tmp/lab/t6.json'));import sys;sys.exit(0 if d['kernel_counters']['exec']['ring_full']>0 else 1)\""
check "T6 agent still running (state running)" "grep -q '\"state\": \"running\"' /tmp/lab/t6.json"
reset

echo "== T7 kernel rate limit"
TYROSD_EBPF_TUNE='{"limits":[300,500,500,200]}' $BIN ebpf run --sensors exec --seconds 12 >/tmp/lab/t7.json 2>/tmp/lab/t7.err &
RUN=$!
sleep 4
/tmp/lab/execgen 0 5 8
wait $RUN
check "T7 rate_limited counted" "python3 -c \"import json;d=json.load(open('/tmp/lab/t7.json'));import sys;sys.exit(0 if d['kernel_counters']['exec']['rate_limited']>0 else 1)\""
reset

echo "== T8 policy: off by default, hard switches win"
check "T8 default is local_off" "$BIN ebpf status | grep -q local_off"
$BIN ebpf enable --mode on >/dev/null 2>&1
check "T8 mode on is accepted" "$BIN ebpf status | grep -q '\"would_run_now\": true'"
check "T8 TYROSD_EBPF=0 wins" "TYROSD_EBPF=0 $BIN ebpf status | grep -q env_off"
touch $D/ebpf.disable
check "T8 ebpf.disable wins" "$BIN ebpf status | grep -q disable_file"
reset

echo "== T9 SIGTERM: orderly end"
$BIN ebpf run --sensors exec,net,udp,integrity --seconds 60 >/dev/null 2>&1 &
RUN=$!
sleep 4
check "T9 11 programs loaded" "[ $(progs) -eq 11 ]"
HP=$(helper_pid); kill -TERM $HP; sleep 2
check "T9 helper left, programs gone" "[ $(progs) -eq 0 ]"
reset
echo "failures: $FAILS"
exit $FAILS
