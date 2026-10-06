# Zro Observer Collector

This directory contains the Linux-side collector boundary for the controlled production candidate.

The Rust binary has two deliberately separate states:

- Default build: capability probe and fail-closed Unix-socket control surface.
- `ebpf` feature: reserved for libbpf-rs loading after generating `vmlinux.h` and validating the target kernel.

Build prerequisites on Ubuntu 24.04 / kernel 6.6+:

```text
bash observer_collector/build.sh
```

The build script performs the following bounded steps:

```text
/sys/kernel/btf/vmlinux
        |
        v
bpftool -> bpf/vmlinux.h -> clang -> bpf/zro_observer.bpf.o
                                      |
                                      v
                          cargo build --features ebpf
```

It prints SHA-256 digests for the collector binary and BPF object. Missing `bpftool`, `clang`, readable BTF, libelf development files, or required kernel permissions produces a `BLOCKED` result.

The current WSL2 environment has BTF but does not have readable tracefs, `bpftool`, or the libelf development headers required by `libbpf-sys`; a default Rust control-plane build passes, but the eBPF feature build and kernel attachment remain blocked. A successful source build must not be interpreted as successful kernel attachment.

The event program emits metadata only: process lifecycle, file write intent/write counts, rename/unlink, and network syscall metadata. It does not read request bodies, response bodies, or arbitrary syscall payloads.

The Unix socket control surface is deliberately fail-closed until a real loader and ring-buffer consumer are active. It reports `OBSERVER_UNAVAILABLE` or `OBSERVER_NOT_READY`; it never manufactures a complete envelope from an empty event stream.
