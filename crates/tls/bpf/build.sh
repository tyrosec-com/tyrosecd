#!/bin/sh
# Builds tls.bpf.o for BOTH architectures on any host (CO-RE with core.h, no vmlinux.h: the same sources and the same clang give the
# same bytes, whatever the machine or its kernel) into obj/<arch>/tls.bpf.o, and compares the SHA-256 of each with the RECORDED list
# SHA256SUMS in this directory (checked in, one line per architecture). The release build (build.rs) accepts exactly the objects
# listed there: a different object, an older one or none stops the release.
#   sh build.sh            build and compare with SHA256SUMS (fails when they differ)
#   sh build.sh --record   build and WRITE SHA256SUMS (after a change of tls.bpf.c / core.h; check it in with the change)
# The compiler is pinned (clang.pin); another clang stops the build unless ALLOW_OTHER_CLANG=1 (development build, then --record is refused).
# Needs clang (pinned), libbpf-dev and linux-libc-dev (image `ebpf-spike-dev`, or the pinned image of the eBPF build:
# agent/build/Dockerfile.ebpf), llvm-strip optional.
set -e
cd "$(dirname "$0")"
PIN=$(tr -d ' \n' < clang.pin)
CL=${CLANG:-clang}
V=$($CL --version | sed -n 's/.*clang version \([0-9][0-9.]*\).*/\1/p' | head -1)
if [ "$V" != "$PIN" ] && [ "$ALLOW_OTHER_CLANG" != 1 ]; then
  echo "clang $V found, clang $PIN is pinned (bpf/clang.pin). Use the pinned build image or ALLOW_OTHER_CLANG=1 for a development build." >&2
  exit 1
fi
if [ "$1" = "--record" ] && [ "$V" != "$PIN" ]; then
  echo "refusing to record hashes made with clang $V (pinned: $PIN)" >&2
  exit 1
fi
# no build directory in the object (debug line information): same bytes from any path
PFX="-fdebug-prefix-map=$(pwd)=/tls -ffile-prefix-map=$(pwd)=/tls"
HOST=$(uname -m)
INC=""
[ -d /usr/include/$HOST-linux-gnu ] && INC="-I/usr/include/$HOST-linux-gnu"
for TA in x86 arm64; do
  mkdir -p obj/$TA
  $CL -g -O2 -target bpf -D__TARGET_ARCH_$TA -Wall -Werror $PFX $INC -I. -c tls.bpf.c -o obj/$TA/tls.bpf.o
  llvm-strip -g obj/$TA/tls.bpf.o 2>/dev/null || true # BTF stays, the DWARF debug data goes
done
export LC_ALL=C
SUMS=$(sha256sum obj/x86/tls.bpf.o obj/arm64/tls.bpf.o)
if [ "$1" = "--record" ]; then
  echo "$SUMS" > SHA256SUMS
  echo "recorded in bpf/SHA256SUMS:"
  cat SHA256SUMS
elif [ -f SHA256SUMS ] && [ "$(cat SHA256SUMS)" = "$SUMS" ]; then
  echo "objects match bpf/SHA256SUMS:"
  echo "$SUMS"
else
  echo "the objects differ from the recorded bpf/SHA256SUMS (or it is missing):" >&2
  echo "$SUMS" >&2
  echo "after a deliberate change run: sh build.sh --record" >&2
  exit 2
fi
