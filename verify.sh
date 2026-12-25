#!/bin/sh
# Rebuild the official tyrosecd binary from this source and compare it (see VERIFY.md).
# Run in the root folder of this repository:  sh verify.sh 0.5.8 [x86_64|aarch64] [sensors]
# Requires: docker, curl, sha256sum. Builds in the fixed environment from build/Dockerfile.
# The standard binary (tyrosecd-<arch>) has NO eBPF sensors. The third argument "sensors" verifies the separate sensor artifact
# (tyrosecd-sensors-<arch>): the BPF object is built first in the pinned image build/Dockerfile.ebpf and its checksums are compared
# with the published ebpf-SHA256SUMS (the TLS observer's objects with crates/tls/bpf/SHA256SUMS), then the binary is built with --features ebpf,tls-bpf.
set -eu
VERSION="${1:?specify a version, e.g. sh verify.sh 0.5.8}"
ARCH="${2:-x86_64}"
SENSORS="${3:-}"
case "$ARCH" in x86_64|aarch64) ;; *) echo "architecture: x86_64 or aarch64"; exit 2 ;; esac
case "$SENSORS" in ""|sensors) ;; *) echo "third argument: sensors (or nothing)"; exit 2 ;; esac
TARGET="$ARCH-unknown-linux-musl"
BASE="https://get.tyrosec.com/releases/$VERSION"
if [ "$SENSORS" = sensors ]; then
  FEATURES="--features ebpf,tls-bpf"; ARTIFACT="tyrosecd-sensors-$ARCH"
else
  # explicit: the standard build never contains the sensors, whatever the default features become
  FEATURES="--no-default-features"; ARTIFACT="tyrosecd-$ARCH"
fi

echo ">> build environment (build/Dockerfile)"
docker build -q -t tyrosecd-build build >/dev/null

if [ "$SENSORS" = sensors ]; then
  echo ">> BPF objects (build/Dockerfile.ebpf, pinned clang)"
  docker build -q -t tyrosecd-ebpf-build -f build/Dockerfile.ebpf build >/dev/null
  docker run --rm -v "$(pwd)/ebpf:/e" -w /e tyrosecd-ebpf-build sh build.sh >/dev/null
  curl -fsSL "$BASE/ebpf-SHA256SUMS" > .verify-ebpf-official.sums
  if cmp -s ebpf/obj/SHA256SUMS .verify-ebpf-official.sums; then echo ">> BPF objects identical to the published ones"; else rm -f .verify-ebpf-official.sums; echo ">> MISMATCH in the BPF objects (ebpf/obj/SHA256SUMS)"; exit 1; fi
  rm -f .verify-ebpf-official.sums
  # the BPF objects of the TLS observer: built from the same pinned image; the list of hashes is part of the source (crates/tls/bpf/SHA256SUMS),
  # build.sh stops when the objects differ from it
  docker run --rm -v "$(pwd)/crates/tls/bpf:/t" -w /t tyrosecd-ebpf-build sh build.sh >/dev/null || { echo ">> MISMATCH in the BPF objects of the TLS observer (crates/tls/bpf/SHA256SUMS)"; exit 1; }
fi

echo ">> building $ARTIFACT $VERSION"
# Mount the source under /src/agent – the same path as in the official build (does not end up in the binary)
docker run --rm -e TYROSD_VERSION="$VERSION" -v "$(pwd):/src/agent:ro" -w /src/agent \
  -v tyrosecd-verify-target:/target tyrosecd-build \
  sh -c "cargo zigbuild --locked --release -p tyrosd-cli $FEATURES --target $TARGET 2>&1 | tail -1 && sha256sum /target/$TARGET/release/tyrosecd" \
  | tee /dev/stderr | tail -1 | awk '{print $1}' > .verify-local.sha

echo ">> official checksum ($BASE/SHA256SUMS)"
curl -fsSL "$BASE/SHA256SUMS" | awk -v f="$ARTIFACT" '$2 == f || $2 == "*" f {print $1}' > .verify-official.sha

# licence notices (Apache-2.0 / DRL-1.1 texts of the rule sets whose patterns are inside the binary): the official release carries them
# as THIRD_PARTY_LICENSES.txt; the built program prints the same text with `tyrosecd licenses` (only checked for x86_64: runs in alpine)
if [ "$ARCH" = x86_64 ]; then
  LL=$(docker run --rm -v tyrosecd-verify-target:/target:ro alpine /target/$TARGET/release/tyrosecd licenses 2>/dev/null | sha256sum | awk '{print $1}')
  LO=$(curl -fsSL "$BASE/THIRD_PARTY_LICENSES.txt" 2>/dev/null | sha256sum | awk '{print $1}')
  if [ "$LL" = "$LO" ]; then echo ">> THIRD_PARTY_LICENSES.txt matches 'tyrosecd licenses' of the rebuilt program"; else echo ">> note: THIRD_PARTY_LICENSES.txt of the release differs from (or is missing for) the rebuilt program"; fi
fi

L=$(cat .verify-local.sha); O=$(cat .verify-official.sha); rm -f .verify-local.sha .verify-official.sha
echo "local:    $L"
echo "official: $O"
if [ -n "$O" ] && [ "$L" = "$O" ]; then
  echo ">> identical – the official binary $ARTIFACT $VERSION is built from exactly this source code."
else
  echo ">> MISMATCH – please report to info@tyrosec.com (version, architecture, both checksums)."
  exit 1
fi
