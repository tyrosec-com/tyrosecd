What a release with the eBPF sensors needs (status 19.12.2026, agent 0.9.20 unreleased)
=====================================================================================

1. BPF objects for BOTH architectures, built with the pinned clang
   - sh agent/ebpf/build.sh   (x86_64 and aarch64 in one run, on any host; compiler version in clang.pin)
   - result: obj/<arch>/tyrosd.bpf.o, obj/SHA256SUMS, obj/BUILDINFO (clang version, hash of the sources)
   - building twice gives identical bytes (checked); the build stops with another clang (ALLOW_OTHER_CLANG=1 = development)

2. The build image for the objects: agent/build/Dockerfile.ebpf (pinned base by digest, clang-14, llvm-14, libbpf-dev,
   linux-libc-dev with exact versions). A second image next to tyrosecd-build, so that the verified rebuild of the standard
   binary (verify.sh) does not change. Checked 19.12.: it builds objects with the SAME SHA-256 as the lab image (see SHA256SUMS).
   docker build -t tyrosecd-ebpf-build -f agent/build/Dockerfile.ebpf agent/build
   docker run --rm -v "$(pwd)/agent/ebpf:/e" -w /e tyrosecd-ebpf-build sh build.sh

3. Standard release = WITHOUT sensors; sensors = a separate artifact
   - cargo build --release -p tyrosd-cli                      standard build, no sensors, needs no object (ci/live/release-agent.sh,
                                                              agent/verify.sh and ci/local/h/build-agent.sh set --no-default-features
                                                              explicitly)
   - cargo build --release -p tyrosd-cli --features ebpf      build WITH sensors; crates/ebpf/build.rs stops when
       * obj/<arch>/tyrosd.bpf.o is missing, or
       * its SHA-256 is not the one in obj/SHA256SUMS, or
       * the hash of src/*.c src/*.h is not the one in obj/BUILDINFO (an object from an older source state)
     (development and tests in the release profile: --features tyrosd-ebpf/allow-no-object turns the errors into warnings)
   - ci/live/build-agent-sensors.sh <version>   builds objects (image of 2.) and both binaries into dist/release/<version>-sensors/
     (tyrosecd-sensors-<arch>, ebpf-SHA256SUMS, ebpf-BUILDINFO, SHA256SUMS); publishes nothing
   - the TLS observer (feature tls-bpf, own object per architecture, built by crates/tls/bpf/build.sh in the same pinned image) is part of the sensor
     artifact (--features ebpf,tls-bpf): crates/tls/bpf/SHA256SUMS is checked in and crates/tls/build.rs accepts exactly those objects in a release

4. verify.sh <version> <arch> sensors rebuilds the object in the second image, compares obj/SHA256SUMS with the published
   ebpf-SHA256SUMS and rebuilds the binary with --features ebpf (see VERIFY.md).

5. Licenses: deny.toml (agent/deny.toml) lists the allowed licenses; run `cargo deny check licenses` (cargo-deny is not
   part of the current build image; the check was done by hand against Cargo.lock, see the report).

6. Not part of the build but needed before sensors are switched on for customers: a run under the INSTALLED unit
   (enable -> drop-in -> restart -> sensors), kernel matrix 5.10 / 6.1 / 6.8, 24 h quiet test (see the review of 19.12.).

7. Standard release and the eBPF probe (review 2026-12-19, H2): the standard release reads files only (reason passive_only, check passive). The
   active probe (child process, bpf(2) calls) runs only in the sensor build, with the local key (tyrosecd ebpf enable) or on request
   (tyrosecd ebpf probe --active), and only on kernel 5.8+ with BTF, not on the block list (UEK, RHEL 8.1, RHEL 9 5.14.0-410+ ...).
   `tyrosecd ebpf enable` and `tyrosecd tls enable` stop in the standard release without writing anything.

8. Roll-out order for attack chains: update the central server (ingest) first, then put `send` into chain.conf on any server.
