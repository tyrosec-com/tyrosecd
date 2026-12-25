#!/bin/bash
# HTTP/2 and HTTP/1.1 coverage under load (inside WSL): h2load / hey against nginx with the helper attached
# usage: tls-h2.sh [image] [mode: h2|h1|h2pre]   h2pre = connections that exist BEFORE the helper attaches
IMG=${1:-spike-nginx-u24}
MODE=${2:-h2}
BIN=${BIN:-/t/release/tyrosecd}
docker rm -f tn-h2 tlsh >/dev/null 2>&1
docker network inspect tls-net >/dev/null 2>&1 || docker network create tls-net >/dev/null
docker run -d --name tn-h2 --network tls-net --network-alias web $IMG >/dev/null; sleep 2
HELPER="docker run -d --name tlsh --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro -v tyrosd-tls-target:/t:ro ebpf-spike-dev $BIN tls helper --secs 26"
CL="docker run --rm --network tls-net spike-client"
case $MODE in
h2)
  $HELPER >/dev/null; sleep 3
  $CL h2load -n 20000 -c 10 -m 10 -d /etc/hostname https://web/post 2>&1 | grep -E "^requests|^status codes|^finished|req/s"
  ;;
h1)
  $HELPER >/dev/null; sleep 3
  $CL h2load --h1 -n 20000 -c 10 -d /etc/hostname https://web/post 2>&1 | grep -E "^requests|^status codes|^finished|req/s"
  ;;
h2pre)
  # long-lived h2 connections first, then the helper attaches in the middle
  ( $CL h2load -D 20 -c 4 -m 4 --rps 100 -d /etc/hostname https://web/post 2>&1 | grep -E "^requests|^status codes|req/s" ) &
  sleep 5; $HELPER >/dev/null; sleep 3
  $CL h2load -n 4000 -c 4 -m 4 -d /etc/hostname https://web/post 2>&1 | grep -E "^requests|^status codes"
  wait
  ;;
esac
docker wait tlsh >/dev/null
docker logs tlsh 2>&1 | grep '"t":"stats"' | tail -1 | cut -c1-1100
docker rm -f tn-h2 tlsh >/dev/null 2>&1
