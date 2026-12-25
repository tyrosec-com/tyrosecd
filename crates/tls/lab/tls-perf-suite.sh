#!/bin/bash
# usage: tls-perf-suite.sh <image> <conns> <qps> <methods...>   (runs none/helper alternating, two rounds)
IMG=$1; C=$2; Q=$3; shift 3
cd "$(dirname "$0")"
for m in "$@"; do
  for md in none helper none helper; do
    bash tls-perf.sh $md $C $Q $m $IMG 2>&1 | grep -v '^{' | head -9
  done
done
