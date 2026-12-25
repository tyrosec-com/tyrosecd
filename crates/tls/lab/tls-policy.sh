# TLS policy gates (lab: WSL host, supervisor in the foreground, policy file stands in for the heartbeat)
BIN=/tmp/integ-lab-tyrosecd
DD=/var/lib/tyrosecd
mkdir -p $DD; cp -a $DD /tmp/integ-dd-backup 2>/dev/null
echo '{"level":"A"}' > $DD/ebpf-probe.json
POL=/tmp/integ-policy.json
docker rm -f integ-fo >/dev/null 2>&1
docker run -d --name integ-fo --network tls-net --network-alias web spike-nginx-u24 >/dev/null; sleep 2
helper() { pgrep -f "integ-lab-tyrosecd tls helper" | head -1; }
progs() { docker run --rm --privileged --pid=host ebpf-spike-dev bpftool prog show 2>/dev/null | grep -c ' name tyrosec_'; }
setmode() { echo "{\"mode\":\"$1\",\"since\":1,\"text_version\":1,\"mail_ack\":false,\"include_uri\":false}" > $DD/tls-mode.json; }
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fi; }
pkill -f "integ-lab-tyrosecd tls supervise" 2>/dev/null
echo '{}' > $POL; setmode shadow
TYROSD_TLS_POLL_SECS=1 TYROSD_TLS_LAB_POLICY_FILE=$POL $BIN tls supervise > /tmp/integ-sup.log 2>&1 &
SUP=$!
sleep 8
check "P1 old central (no key), local shadow: helper runs" "[ -n \"\$(helper)\" ] && [ \$(progs) -gt 0 ]"
echo '{"tls":{"enabled":false,"disable":true}}' > $POL; sleep 9
check "P2 central disable: helper ended, 0 programs" "[ -z \"\$(helper)\" ] && [ \$(progs) -eq 0 ]"
grep -o '"blocked":"[^"]*"' $DD/tls-state.json | head -1
echo '{"tls":{"enabled":true,"ack":true}}' > $POL; sleep 9
check "P3 central enabled again: helper runs again" "[ -n \"\$(helper)\" ]"
echo '{"tls":{"enabled":true,"disable":true}}' > $POL; sleep 9
check "P4 disable:true wins over enabled:true" "[ -z \"\$(helper)\" ] && [ \$(progs) -eq 0 ]"
setmode auto; echo '{}' > $POL; sleep 6
check "P5 auto without central key: not started" "[ -z \"\$(helper)\" ]"
echo '{"tls":{"enabled":true,"ack":false}}' > $POL; sleep 6
check "P6 auto, enabled but no consent: not started" "[ -z \"\$(helper)\" ]"; grep -o '"blocked":"[^"]*"' $DD/tls-state.json | head -1
echo '{"tls":{"enabled":true,"ack":true}}' > $POL; sleep 9
check "P7 auto with consent: helper runs" "[ -n \"\$(helper)\" ]"
setmode off; sleep 6
check "P8 local off: helper ended even with central enabled" "[ -z \"\$(helper)\" ] && [ \$(progs) -eq 0 ]"
kill $SUP; sleep 1; pkill -f "integ-lab-tyrosecd tls" 2>/dev/null
rm -f $DD/tls-mode.json $DD/tls-state.json $DD/ebpf-probe.json $DD/tls-backoff.json
docker rm -f integ-fo >/dev/null 2>&1
