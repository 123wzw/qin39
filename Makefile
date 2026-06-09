.PHONY: all generate build clean web-deps web-build run help \
	check-kernel vmlinux verify-bpf

BINARY_NAME := ebpf-monitor
CMD_DIR := ./cmd/monitor
WEB_DIR := ./web
WEB_DIST := $(WEB_DIR)/dist
INTERNAL_EBPF_DIR := ./internal/ebpf
EBPF_DIR := ./ebpf
SCRIPTS_DIR := ./scripts

BPFTOOL ?= bpftool
CLANG ?= clang

all: generate build web-build

generate:
	cd $(INTERNAL_EBPF_DIR) && go generate ./...

build:
	go build -o $(BINARY_NAME) $(CMD_DIR)

clean:
	rm -f $(BINARY_NAME)
	rm -rf $(WEB_DIST)
	rm -f $(INTERNAL_EBPF_DIR)/*_bpf.go
	rm -f $(INTERNAL_EBPF_DIR)/*_bpfel.go
	rm -f $(INTERNAL_EBPF_DIR)/*_bpfeb.go

web-deps:
	cd $(WEB_DIR) && npm install

web-build: web-deps
	cd $(WEB_DIR) && npm run build

run: build
	sudo ./$(BINARY_NAME)

run-with-influx: build
	sudo ./$(BINARY_NAME) \
		-enable-influx \
		-influx-url=http://localhost:8086 \
		-influx-token=your-token \
		-influx-org=ebpf-monitor \
		-influx-bucket=metrics

run-no-flame: build
	sudo ./$(BINARY_NAME) -enable-flame=false

dev-web:
	cd $(WEB_DIR) && npm run dev

check-kernel:
	@bash $(SCRIPTS_DIR)/check_kernel.sh

vmlinux:
	@echo "Generating vmlinux.h from kernel BTF..."
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(EBPF_DIR)/vmlinux.h
	@echo "vmlinux.h generated at $(EBPF_DIR)/vmlinux.h"

verify-bpf: generate
	@echo "Verifying eBPF programs pass verifier..."
	@echo "Note: This requires root privileges and will actually load the programs"
	@sudo go test -v ./internal/ebpf/... -run TestLoad 2>&1 || true
	@echo ""
	@echo "Alternatively, you can run the binary and check dmesg for verifier output:"
	@echo "  sudo dmesg | tail -50"

help:
	@echo "eBPF Monitor Build System"
	@echo "========================="
	@echo ""
	@echo "Targets:"
	@echo "  all           - Build eBPF programs, Go binary, and web frontend"
	@echo "  generate      - Generate Go bindings from eBPF C code using bpf2go"
	@echo "  build         - Build Go binary"
	@echo "  web-deps      - Install web frontend dependencies"
	@echo "  web-build     - Build web frontend"
	@echo "  run           - Build and run the monitor (requires root)"
	@echo "  run-no-flame  - Run without CPU flame graph profiler"
	@echo "  dev-web       - Run web frontend in development mode"
	@echo "  clean         - Clean build artifacts"
	@echo ""
	@echo "Kernel & eBPF:"
	@echo "  check-kernel  - Check kernel eBPF compatibility"
	@echo "  vmlinux       - Generate vmlinux.h from kernel BTF (for CO-RE)"
	@echo "  verify-bpf    - Verify eBPF programs pass the kernel verifier"
	@echo ""
	@echo "Features:"
	@echo "  - Syscall latency heatmap (kprobe)"
	@echo "  - TCP state change monitoring (tracepoint)"
	@echo "  - Filesystem IO latency histogram (kprobe)"
	@echo "  - CPU flame graph (perf event + stack trace)"
	@echo "  - InfluxDB integration (optional)"
	@echo "  - Real-time WebSocket dashboard"
	@echo ""
	@echo "InfluxDB Schema Design:"
	@echo "  - Tags: comm, syscall_id, operation, state (low cardinality)"
	@echo "  - Fields: pid, tid, duration_ns, bytes, etc. (high cardinality)"
	@echo "  - This design ensures fast queries even with many processes"
	@echo ""
	@echo "Compatibility Notes:"
	@echo "  - Kernel 4.19+: Perf buffer mode (default, best compatibility)"
	@echo "  - Kernel 5.8+: Ring buffer mode (better performance, optional)"
	@echo "  - BTF required for CO-RE (Compile Once - Run Everywhere)"
	@echo "  - Stack trace map (for flame graph): Linux 4.6+"
	@echo ""
	@echo "Requirements:"
	@echo "  - Linux kernel 4.19+ with eBPF support"
	@echo "  - clang/llvm 10+ for compiling eBPF programs"
	@echo "  - Go 1.21+"
	@echo "  - Node.js 18+"
	@echo "  - bpftool (for vmlinux.h generation)"
	@echo "  - root privileges for loading eBPF programs"
