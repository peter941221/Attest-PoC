#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
collector_root="$repo_root/observer_collector"
bpf_dir="$collector_root/bpf"

bpftool_bin=""
if command -v bpftool >/dev/null 2>&1; then
  candidate="$(command -v bpftool)"
  if "$candidate" version >/dev/null 2>&1; then
    bpftool_bin="$candidate"
  fi
fi
if [[ -z "$bpftool_bin" ]]; then
  while IFS= read -r candidate; do
    if "$candidate" version >/dev/null 2>&1; then
      bpftool_bin="$candidate"
      break
    fi
  done < <(find /usr/lib/linux-tools /usr/lib/linux-tools-* -type f -name bpftool -perm -u+x 2>/dev/null | sort -r)
fi
[[ -n "$bpftool_bin" ]] || { echo "BLOCKED: a runnable bpftool is required" >&2; exit 2; }
command -v clang >/dev/null || { echo "BLOCKED: clang is required" >&2; exit 2; }
test -r /sys/kernel/btf/vmlinux || { echo "BLOCKED: /sys/kernel/btf/vmlinux is unreadable" >&2; exit 2; }

"$bpftool_bin" btf dump file /sys/kernel/btf/vmlinux format c > "$bpf_dir/vmlinux.h"
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I"$bpf_dir" \
  -c "$bpf_dir/zro_observer.bpf.c" -o "$bpf_dir/zro_observer.bpf.o"
cargo build --release --manifest-path "$collector_root/Cargo.toml" --features ebpf

sha256sum "$collector_root/target/release/zro-observer-collector" "$bpf_dir/zro_observer.bpf.o"
