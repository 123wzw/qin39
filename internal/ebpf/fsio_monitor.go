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

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang fsIoLatency ../../ebpf/fs_io_latency.bpf.c -- -I../../ebpf

type FsIOMonitor struct {
	objs         fsIoLatencyObjects
	readEntry    link.Link
	readExit     link.Link
	writeEntry   link.Link
	writeExit    link.Link
	perfReader   *perf.Reader
	callback     func(IOEvent)
	lostCallback func(uint64)
	stopChan     chan struct{}
	lostCount    uint64
}

func NewFsIOMonitor() (*FsIOMonitor, error) {
	m := &FsIOMonitor{
		stopChan: make(chan struct{}),
	}

	spec, err := loadFsIoLatency()
	if err != nil {
		return nil, fmt.Errorf("loading fs io latency bpf: %w", err)
	}

	if err := spec.LoadAndAssign(&m.objs, &ebpf.CollectionOptions{}); err != nil {
		return nil, fmt.Errorf("loading and assigning fs io bpf objects: %w", err)
	}

	m.readEntry, err = link.Kprobe("vfs_read", m.objs.VfsReadEntry, nil)
	if err != nil {
		m.objs.Close()
		return nil, fmt.Errorf("attaching kprobe to vfs_read: %w", err)
	}

	m.readExit, err = link.Kretprobe("vfs_read", m.objs.VfsReadExit, nil)
	if err != nil {
		m.readEntry.Close()
		m.objs.Close()
		return nil, fmt.Errorf("attaching kretprobe to vfs_read: %w", err)
	}

	m.writeEntry, err = link.Kprobe("vfs_write", m.objs.VfsWriteEntry, nil)
	if err != nil {
		m.readExit.Close()
		m.readEntry.Close()
		m.objs.Close()
		return nil, fmt.Errorf("attaching kprobe to vfs_write: %w", err)
	}

	m.writeExit, err = link.Kretprobe("vfs_write", m.objs.VfsWriteExit, nil)
	if err != nil {
		m.writeEntry.Close()
		m.readExit.Close()
		m.readEntry.Close()
		m.objs.Close()
		return nil, fmt.Errorf("attaching kretprobe to vfs_write: %w", err)
	}

	m.perfReader, err = perf.NewReader(m.objs.IoEvents, 4*1024*1024)
	if err != nil {
		m.writeExit.Close()
		m.writeEntry.Close()
		m.readExit.Close()
		m.readEntry.Close()
		m.objs.Close()
		return nil, fmt.Errorf("creating perf reader: %w", err)
	}

	return m, nil
}

func (m *FsIOMonitor) SetCallback(cb func(IOEvent)) {
	m.callback = cb
}

func (m *FsIOMonitor) SetLostCallback(cb func(uint64)) {
	m.lostCallback = cb
}

func (m *FsIOMonitor) Start() error {
	go m.readLoop()
	return nil
}

func (m *FsIOMonitor) readLoop() {
	type bpfEvent struct {
		PID        uint32
		Comm       [16]byte
		RWFlag     uint8
		Pad1       [7]byte
		DurationNs uint64
		Bytes      int64
		Inode      uint64
		Major      uint32
		Minor      uint32
		Pad2       [4]byte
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
			fmt.Fprintf(os.Stderr, "fs io perf read error: %v\n", err)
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
			fmt.Fprintf(os.Stderr, "parsing fs io event: %v\n", err)
			continue
		}

		if m.callback != nil {
			event := IOEvent{
				PID:       be.PID,
				Comm:      nullTerminatedString(be.Comm[:]),
				RWFlag:    be.RWFlag,
				Duration:  time.Duration(be.DurationNs) * time.Nanosecond,
				Bytes:     be.Bytes,
				Timestamp: time.Now(),
			}
			m.callback(event)
		}
	}
}

func (m *FsIOMonitor) GetLostCount() uint64 {
	return m.lostCount
}

func (m *FsIOMonitor) Close() error {
	close(m.stopChan)
	if m.perfReader != nil {
		m.perfReader.Close()
	}
	if m.readEntry != nil {
		m.readEntry.Close()
	}
	if m.readExit != nil {
		m.readExit.Close()
	}
	if m.writeEntry != nil {
		m.writeEntry.Close()
	}
	if m.writeExit != nil {
		m.writeExit.Close()
	}
	return m.objs.Close()
}
