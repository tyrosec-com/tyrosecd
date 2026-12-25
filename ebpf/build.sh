#!/bin/sh
# Builds the BPF objects (clang, CO-RE, no vmlinux.h) for BOTH architectures on any host:
#   obj/x86_64/tyrosd.bpf.o   obj/aarch64/tyrosd.bpf.o   obj/SHA256SUMS   obj/BUILDINFO
# The Rust crate embeds the object of the target architecture with include_bytes! (crates/ebpf/build.rs). A RELEASE build
# stops when the object is missing; a development build without clang gets none and the helper reports "no_object".
#
# The compiler is pinned (file clang.pin: exact version, e.g. 14.0.6): the same sources and the same clang give the same
# bytes (checked by building twice). Another clang stops the build unless ALLOW_OTHER_CLANG=1 (development).
# Needs: clang (the pinned version), the kernel UAPI headers (linux-libc-dev) and libbpf headers (libbpf-dev); llvm-strip
# is optional. ARCHS="x86_64" builds one architecture only. See README-release.txt for what a release needs.
set -e
cd "$(dirname "$0")"
PIN=$(tr -d ' \n' < clang.pin)
CL=${CLANG:-clang}
V=$($CL --version | sed -n 's/.*clang version \([0-9][0-9.]*\).*/\1/p' | head -1)
if [ "$V" != "$PIN" ] && [ "$ALLOW_OTHER_CLANG" != 1 ]; then
  echo "clang $V found, clang $PIN is pinned (ebpf/clang.pin). Use the pinned build image (README-release.txt) or ALLOW_OTHER_CLANG=1 for a development build." >&2
  exit 1
fi
# the build directory must not end up in the object (debug/BTF line information): same bytes from any path
PFX="-fdebug-prefix-map=$(pwd)=/ebpf -ffile-prefix-map=$(pwd)=/ebpf"
HOST=$(uname -m)
INC=""
[ -d /usr/include/$HOST-linux-gnu ] && INC="-I/usr/include/$HOST-linux-gnu"
for M in ${ARCHS:-x86_64 aarch64}; do
  case "$M" in
    x86_64) TA=x86 ;;
    aarch64) TA=arm64 ;;
    *) echo "unsupported architecture $M" >&2; exit 1 ;;
  esac
  mkdir -p obj/$M
  $CL -g -O2 -target bpf -D__TARGET_ARCH_$TA -Wall -Werror $PFX $INC -Isrc -c src/tyrosd.bpf.c -o obj/$M/tyrosd.bpf.o
  llvm-strip -g obj/$M/tyrosd.bpf.o 2>/dev/null || true
  ls -l obj/$M/tyrosd.bpf.o
  # LAB=1: also the object the verifier must reject (tests of the fail-open path, lab builds only; host architecture)
  if [ "$LAB" = 1 ] && [ "$M" = "$HOST" ]; then
    $CL -g -O2 -target bpf -D__TARGET_ARCH_$TA -Wall $INC -Isrc -c lab/bad.bpf.c -o obj/$M/bad.bpf.o
  fi
done
# checksums of what was built (a release keeps them next to the binary; the checksum of the embedded object can be
# compared with a rebuild in the pinned image)
(cd obj && sha256sum */tyrosd.bpf.o > SHA256SUMS && printf 'clang %s\nsources %s\n' "$V" "$(export LC_ALL=C; cat ../src/*.c ../src/*.h | sha256sum | cut -d' ' -f1)" > BUILDINFO)
cat obj/SHA256SUMS
