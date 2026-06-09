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

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang tcpState ../../ebpf/tcp_state.bpf.c -- -I../../ebpf

type TcpStateMonitor struct {
	objs         tcpStateObjects
	tpLink       link.Link
	perfReader   *perf.Reader
	callback     func(TcpStateEvent)
	lostCallback func(uint64)
	stopChan     chan struct{}
	lostCount    uint64
}

func NewTcpStateMonitor() (*TcpStateMonitor, error) {
	m := &TcpStateMonitor{
		stopChan: make(chan struct{}),
	}

	spec, err := loadTcpState()
	if err != nil {
		return nil, fmt.Errorf("loading tcp state bpf: %w", err)
	}

	if err := spec.LoadAndAssign(&m.objs, &ebpf.CollectionOptions{}); err != nil {
		return nil, fmt.Errorf("loading and assigning tcp state bpf objects: %w", err)
	}

	m.tpLink, err = link.Tracepoint("tcp", "tcp_state_change", m.objs.TcpStateChange, nil)
	if err != nil {
		m.objs.Close()
		return nil, fmt.Errorf("attaching tracepoint tcp:tcp_state_change: %w", err)
	}

	m.perfReader, err = perf.NewReader(m.objs.TcpStateEvents, 4*1024*1024)
	if err != nil {
		m.tpLink.Close()
		m.objs.Close()
		return nil, fmt.Errorf("creating perf reader: %w", err)
	}

	return m, nil
}

func (m *TcpStateMonitor) SetCallback(cb func(TcpStateEvent)) {
	m.callback = cb
}

func (m *TcpStateMonitor) SetLostCallback(cb func(uint64)) {
	m.lostCallback = cb
}

func (m *TcpStateMonitor) Start() error {
	go m.readLoop()
	return nil
}

func (m *TcpStateMonitor) readLoop() {
	type bpfEvent struct {
		PID       uint32
		Comm      [16]byte
		Pad1      [4]byte
		SockAddr  uint64
		OldState  uint8
		NewState  uint8
		Pad2      [2]byte
		SPort     uint16
		DPort     uint16
		SAddr     uint32
		DAddr     uint32
		Pad3      [4]byte
		Timestamp uint64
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
			fmt.Fprintf(os.Stderr, "tcp state perf read error: %v\n", err)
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
			fmt.Fprintf(os.Stderr, "parsing tcp state event: %v\n", err)
			continue
		}

		if m.callback != nil {
			event := TcpStateEvent{
				PID:       be.PID,
				Comm:      nullTerminatedString(be.Comm[:]),
				SockAddr:  be.SockAddr,
				OldState:  be.OldState,
				NewState:  be.NewState,
				SPort:     be.SPort,
				DPort:     be.DPort,
				SAddr:     be.SAddr,
				DAddr:     be.DAddr,
				Timestamp: time.Now(),
			}
			m.callback(event)
		}
	}
}

func (m *TcpStateMonitor) GetLostCount() uint64 {
	return m.lostCount
}

func (m *TcpStateMonitor) GetConnectionCount() (uint32, error) {
	info, err := m.objs.TcpConntrack.Info()
	if err != nil {
		return 0, err
	}
	return info.MaxEntries()
}

func (m *TcpStateMonitor) GetActiveConnections() ([]TcpConnInfo, error) {
	var conns []TcpConnInfo
	var key uint64
	var value tcpConnInfo

	iter := m.objs.TcpConntrack.Iterate()
	for iter.Next(&key, &value) {
		conn := TcpConnInfo{
			SockAddr: key,
			State:    value.State,
			LastSeen: time.Unix(0, int64(value.LastSeen)),
			PID:      value.Pid,
			Comm:     nullTerminatedString(value.Comm[:]),
			SPort:    value.Sport,
			DPort:    value.Dport,
			SAddr:    value.Saddr,
			DAddr:    value.Daddr,
		}
		conns = append(conns, conn)
	}
	if iter.Err() != nil {
		return nil, iter.Err()
	}
	return conns, nil
}

func (m *TcpStateMonitor) Close() error {
	close(m.stopChan)
	if m.perfReader != nil {
		m.perfReader.Close()
	}
	if m.tpLink != nil {
		m.tpLink.Close()
	}
	return m.objs.Close()
}
