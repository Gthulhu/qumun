# Architecture configuration (default: x86_64, can override with ARCH=arm64)
# 
# Usage: 
#   make build              # Build for x86_64 (default)
#   make build ARCH=arm64   # Build for ARM64 (requires cross-compilation tools)
#
# ARM64 cross-compilation requirements:
#   1. Install cross-compiler: sudo apt-get install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
#   2. Install ARM64 dev libraries: sudo apt-get install libelf-dev:arm64 zlib1g-dev:arm64 libzstd-dev:arm64
#   3. May need to configure dpkg for multi-arch: sudo dpkg --add-architecture arm64
#
ARCH ?= x86_64

# Architecture-specific settings
ifeq ($(ARCH),arm64)
    GOARCH_ENV = CGO_ENABLED=1 GOARCH=arm64
    CGO_CC = aarch64-linux-gnu-gcc
    LIBBPF_CC = aarch64-linux-gnu-gcc
else
    GOARCH_ENV = 
    CGO_CC = clang
    LIBBPF_CC = gcc
endif

OUTPUT = output
LIBBPF_SRC = $(abspath libbpf/src)
LIBBPF_OBJ = $(abspath $(OUTPUT)/libbpf.a)
LIBBPF_OBJDIR = $(abspath ./$(OUTPUT)/libbpf)
LIBBPF_DESTDIR = $(abspath ./$(OUTPUT))


# The BPF scheduler is written in Go (ebpf/main.go) and built with tinybpf, which runs TinyGo and LLVM's
# llvm-link, opt, and llc; see ebpf/tinybpf.json. KERNEL_BTF overrides the sched_ext kernel BTF its kfunc prototypes
# come from, ebpf/sched_ext.btf.
BPF_OBJ = ebpf/main.bpf.o
BPF_SRC = ebpf/main.go ebpf/go.mod ebpf/go.sum ebpf/tinybpf.json ebpf/sched_ext.btf
LLVM_DIR ?= $(firstword $(wildcard /usr/lib/llvm-22/bin /usr/lib/llvm-23/bin /usr/local/opt/llvm/bin))
TINYGO ?= tinygo
KERNEL_BTF ?=
TINYBPF_FLAGS = --tinygo "$(shell command -v $(TINYGO))" $(if $(KERNEL_BTF),--kernel-btf "$(abspath $(KERNEL_BTF))")

BASEDIR = $(abspath .)
OUTPUT = output
LIBBPF_INCLUDE_UAPI = $(abspath ./libbpf/include/uapi)
LIBBPF_OBJ = $(abspath $(OUTPUT)/libbpf.a)
LIBBPF_OBJDIR = $(abspath ./$(OUTPUT)/libbpf)
LIBBPF_DESTDIR = $(abspath ./$(OUTPUT))
CGOFLAG = $(GOARCH_ENV) CC=$(CGO_CC) CGO_CFLAGS="-I$(BASEDIR) -I$(BASEDIR)/$(OUTPUT)" CGO_LDFLAGS="-lelf -lz $(LIBBPF_OBJ) -lzstd $(BASEDIR)/libwrapper.a"
GO_LDFLAGS = -checklinkname=0

.PHONY: build
build: clean $(BPF_OBJ) libbpf libbpf-uapi wrapper
	$(CGOFLAG) go build -ldflags "$(GO_LDFLAGS) -w -s" main.go

.PHONY: bench
bench:
	go test -ldflags="$(GO_LDFLAGS)" ./internal/schedbridge -bench=. -benchmem

.PHONY: test-hotpath
test-hotpath: build
	$(CGOFLAG) go test -ldflags="$(GO_LDFLAGS)" ./goland_core ./internal/schedbridge ./util

.PHONY: bench-select-cpu
bench-select-cpu:
	$(CGOFLAG) go test -v -ldflags="$(GO_LDFLAGS)" ./goland_core -run='^$$' -bench=BenchmarkSelectCPU -benchmem -count=5

test: build
	@echo "Running scheduler test..."
	@chmod +x scripts/test_scheduler.sh
	@vng -r v6.12.2 -- bash scripts/test_scheduler.sh

# Checks kernel mode's treatment of priority tasks in a guest without idle CPUs. VNG_KERNEL is the kernel to boot.
VNG_KERNEL ?= v6.12.2
.PHONY: test-priority
test-priority: build
	$(CGOFLAG) go test -c -o priority.test -ldflags="$(GO_LDFLAGS)" ./goland_core
	vng -r $(VNG_KERNEL) --cpus 4 --user root -- \
		env QUMUN_KERNEL_TEST_OBJ=$(BASEDIR)/ebpf/main.bpf.o ./priority.test -test.v -test.run TestPriorityKernelMode

.PHONY: libbpf-uapi
libbpf-uapi: $(LIBBPF_SRC)
	UAPIDIR=$(LIBBPF_DESTDIR) \
		$(MAKE) -C $(LIBBPF_SRC) install_uapi_headers

.PHONY: libbpf
libbpf: $(LIBBPF_SRC) $(wildcard $(LIBBPF_SRC)/*.[ch])
	$(MAKE) -C $(LIBBPF_SRC) clean
	CC="$(LIBBPF_CC)" CFLAGS="-g -O2 -Wall -fpie" \
	   $(MAKE) -C $(LIBBPF_SRC) \
		BUILD_STATIC_ONLY=1 \
		OBJDIR=$(LIBBPF_OBJDIR) \
		DESTDIR=$(LIBBPF_DESTDIR) \
		INCLUDEDIR= LIBDIR= UAPIDIR= install
	$(eval STATIC=-extldflags -static)

dep:
	git clone https://github.com/libbpf/libbpf.git && \
	cd libbpf/src && \
	git checkout 09b9e83 && \
	make && \
	sudo make install && \
	cd - && \
	git clone -b feat/skel https://github.com/Gthulhu/libbpfgo.git

$(BPF_OBJ): $(BPF_SRC)
	cd ebpf && PATH="$(LLVM_DIR):$$PATH" go tool tinybpf build $(TINYBPF_FLAGS) .

.PHONY: bpf
bpf: $(BPF_OBJ)

# Regenerate ebpf/sched_ext.btf from the scx submodule's vmlinux.h, after adding a kfunc or updating scx.
.PHONY: sched-ext-btf
sched-ext-btf:
	./scripts/gen_sched_ext_btf.sh

wrapper:
	bpftool gen skeleton ebpf/main.bpf.o > main.skeleton.h
	$(CGO_CC) -g -O2 -Wall -fPIC -c wrapper.c -o wrapper.o
	$(CGO_CC) -g -O2 -Wall -fPIC -c hotpath.c -o hotpath.o
	ar rcs libwrapper.a wrapper.o hotpath.o

clean:
	rm $(BPF_OBJ) || true
	rm libwrapper.a || true
	rm *.skeleton.h || true
	rm *.ll *.o || true
	rm main || true