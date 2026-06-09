#!/bin/bash

echo "=== eBPF Monitor - Kernel Compatibility Check ==="
echo ""

KERNEL_VERSION=$(uname -r)
echo "Kernel version: $KERNEL_VERSION"

KERNEL_MAJOR=$(echo "$KERNEL_VERSION" | cut -d. -f1)
KERNEL_MINOR=$(echo "$KERNEL_VERSION" | cut -d. -f2)
echo "Major: $KERNEL_MAJOR, Minor: $KERNEL_MINOR"
echo ""

PASS=true

echo "[1] Checking eBPF support..."
if [ -f /proc/config.gz ]; then
    if zcat /proc/config.gz | grep -q "CONFIG_BPF=y"; then
        echo "  ✓ CONFIG_BPF=y"
    else
        echo "  ✗ CONFIG_BPF is not set"
        PASS=false
    fi
    if zcat /proc/config.gz | grep -q "CONFIG_BPF_SYSCALL=y"; then
        echo "  ✓ CONFIG_BPF_SYSCALL=y"
    else
        echo "  ✗ CONFIG_BPF_SYSCALL is not set"
        PASS=false
    fi
else
    echo "  ⚠ /proc/config.gz not found, skipping config check"
fi
echo ""

echo "[2] Checking BPF types..."
if [ -d /sys/kernel/btf ]; then
    echo "  ✓ BTF (BPF Type Format) supported"
    BTF_SUPPORTED=true
else
    echo "  ✗ BTF not supported (CO-RE won't work)"
    BTF_SUPPORTED=false
    PASS=false
fi
echo ""

echo "[3] Checking tracepoints..."
if [ -d /sys/kernel/debug/tracing/events/syscalls ]; then
    echo "  ✓ syscall tracepoints available"
else
    echo "  ⚠ syscall tracepoints not found (debugfs not mounted?)"
fi
if [ -d /sys/kernel/debug/tracing/events/tcp ]; then
    echo "  ✓ tcp tracepoints available"
else
    echo "  ⚠ tcp tracepoints not found (debugfs not mounted?)"
fi
echo ""

echo "[4] Checking required helpers..."
if [ "$BTF_SUPPORTED" = true ]; then
    echo "  bpf_get_current_pid_tgid: available (kernel 4.2+)"
    echo "  bpf_perf_event_output: available (kernel 4.1+)"
    echo "  bpf_ktime_get_ns: available (kernel 4.1+)"
else
    echo "  ⚠ Cannot verify helpers without BTF"
fi
echo ""

echo "[5] Ring buffer support (kernel 5.8+)..."
if [ "$KERNEL_MAJOR" -ge 5 ] && [ "$KERNEL_MINOR" -ge 8 ]; then
    echo "  ✓ Ring buffer supported"
else
    echo "  ✗ Ring buffer not supported, using perf buffer instead"
fi
echo ""

echo "[6] LRU hash map support (kernel 4.10+)..."
if [ "$KERNEL_MAJOR" -ge 5 ] || ([ "$KERNEL_MAJOR" -eq 4 ] && [ "$KERNEL_MINOR" -ge 10 ]); then
    echo "  ✓ LRU hash maps supported"
else
    echo "  ✗ LRU hash maps not supported (will fall back to regular hash)"
fi
echo ""

echo "=== Summary ==="
if [ "$PASS" = true ]; then
    echo "✓ Kernel is compatible with eBPF Monitor"
    echo ""
    echo "Recommended map types for this kernel:"
    if [ "$KERNEL_MAJOR" -ge 5 ] && [ "$KERNEL_MINOR" -ge 8 ]; then
        echo "  - Events: Ring buffer (higher performance)"
    else
        echo "  - Events: Perf buffer (compatible mode)"
    fi
    if [ "$KERNEL_MAJOR" -ge 5 ] || ([ "$KERNEL_MAJOR" -eq 4 ] && [ "$KERNEL_MINOR" -ge 10 ]); then
        echo "  - Start time tracking: LRU hash (auto-cleanup)"
    else
        echo "  - Start time tracking: Regular hash (manual cleanup needed)"
    fi
else
    echo "✗ Kernel may not be fully compatible"
    echo "  Please check the items marked with ✗ above"
fi
echo ""

echo "To generate vmlinux.h for CO-RE:"
echo "  bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/vmlinux.h"
