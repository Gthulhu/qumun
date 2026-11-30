#!/usr/bin/env bash
# Regenerate ebpf/sched_ext.btf, the sched_ext kernel BTF that tinybpf copies the scheduler's kfunc prototypes from,
# from the vmlinux.h and headers of the scx submodule. Run it after adding a kfunc to ebpf/main.go (and to
# ebpf/tools/kfuncs.bpf.c) or updating scx.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${ARCH:-x86}"
S="${ROOT}/scx/scheds"
obj="$(mktemp --suffix=.o)"
trap 'rm -f "${obj}"' EXIT

clang -g -O2 -target bpf -D__TARGET_ARCH_${ARCH} \
	-I "${S}/vmlinux" -I "${S}/vmlinux/arch/${ARCH}" -I "${S}/include" -I "${S}/include/arch/${ARCH}" \
	-I "${S}/include/bpf-compat" -I "${S}/include/lib" -I "${LIBBPF_INCLUDE:-${ROOT}/output}" \
	-c "${ROOT}/ebpf/tools/kfuncs.bpf.c" -o "${obj}"
(cd "${ROOT}/ebpf" && go run ./tools/kernelbtf "${obj}" sched_ext.btf)
echo "wrote ${ROOT}/ebpf/sched_ext.btf"
