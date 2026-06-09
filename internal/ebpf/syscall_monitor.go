package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang syscallLatency ../../ebpf/syscall_latency.bpf.c -- -I../../ebpf

type SyscallMonitor struct {
	objs          syscallLatencyObjects
	enterLink     link.Link
	exitLink      link.Link
	perfReader    *perf.Reader
	callback      func(SyscallEvent)
	lostCallback  func(uint64)
	stopChan      chan struct{}
	lostCount     uint64
}

func NewSyscallMonitor() (*SyscallMonitor, error) {
	m := &SyscallMonitor{
		stopChan: make(chan struct{}),
	}

	spec, err := loadSyscallLatency()
	if err != nil {
		return nil, fmt.Errorf("loading syscall latency bpf: %w", err)
	}

	if err := spec.LoadAndAssign(&m.objs, &ebpf.CollectionOptions{}); err != nil {
		return nil, fmt.Errorf("loading and assigning syscall bpf objects: %w", err)
	}

	m.enterLink, err = link.Kprobe("__x64_sys_enter", m.objs.SysEnter, nil)
	if err != nil {
		m.objs.Close()
		return nil, fmt.Errorf("attaching kprobe to __x64_sys_enter: %w", err)
	}

	m.exitLink, err = link.Kprobe("__x64_sys_exit", m.objs.SysExit, nil)
	if err != nil {
		m.enterLink.Close()
		m.objs.Close()
		return nil, fmt.Errorf("attaching kprobe to __x64_sys_exit: %w", err)
	}

	m.perfReader, err = perf.NewReader(m.objs.SyscallEvents, 4*1024*1024)
	if err != nil {
		m.exitLink.Close()
		m.enterLink.Close()
		m.objs.Close()
		return nil, fmt.Errorf("creating perf reader: %w", err)
	}

	return m, nil
}

func (m *SyscallMonitor) SetCallback(cb func(SyscallEvent)) {
	m.callback = cb
}

func (m *SyscallMonitor) SetLostCallback(cb func(uint64)) {
	m.lostCallback = cb
}

func (m *SyscallMonitor) Start() error {
	go m.readLoop()
	return nil
}

func (m *SyscallMonitor) readLoop() {
	type bpfEvent struct {
		PID        uint32
		TID        uint32
		Comm       [16]byte
		SyscallID  uint32
		Pad        uint32
		DurationNs uint64
		Timestamp  uint64
	}

	for {
		select {
		case <-m.stopChan:
			return
		default:
		}

		record, err := m.perfReader.Read()
		if err != nil {
			if os.IsClosed(err) {
				return
			}
			fmt.Fprintf(os.Stderr, "syscall perf read error: %v\n", err)
			continue
		}

		if record.LostSamples != 0 {
			m.lostCount += record.LostSamples
			if m.lostCallback != nil {
				m.lostCallback(record.LostSamples)
			}
			continue
		}

		var be bpfEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &be); err != nil {
			fmt.Fprintf(os.Stderr, "parsing syscall event: %v\n", err)
			continue
		}

		if m.callback != nil {
			event := SyscallEvent{
				PID:       be.PID,
				TID:       be.TID,
				Comm:      nullTerminatedString(be.Comm[:]),
				SyscallID: be.SyscallID,
				Duration:  time.Duration(be.DurationNs) * time.Nanosecond,
				Timestamp: time.Now(),
			}
			m.callback(event)
		}
	}
}

func (m *SyscallMonitor) GetLostCount() uint64 {
	return m.lostCount
}

func (m *SyscallMonitor) Close() error {
	close(m.stopChan)
	if m.perfReader != nil {
		m.perfReader.Close()
	}
	if m.enterLink != nil {
		m.enterLink.Close()
	}
	if m.exitLink != nil {
		m.exitLink.Close()
	}
	return m.objs.Close()
}
