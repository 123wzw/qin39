package ebpf

import (
	"fmt"
	"sync"
)

type LostEvent struct {
	Type     string
	Count    uint64
}

type MonitorManager struct {
	syscallMonitor  *SyscallMonitor
	tcpMonitor      *TcpStateMonitor
	fsioMonitor     *FsIOMonitor
	cpuFlameMonitor *CPUFlameMonitor
	mu              sync.RWMutex
	running         bool

	SyscallCallback  func(SyscallEvent)
	TcpCallback      func(TcpStateEvent)
	IoCallback       func(IOEvent)
	LostCallback     func(LostEvent)
	EnableCPUFlame   bool
}

func NewMonitorManager() *MonitorManager {
	return &MonitorManager{}
}

func (m *MonitorManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		return fmt.Errorf("monitor already running")
	}

	var err error

	m.syscallMonitor, err = NewSyscallMonitor()
	if err != nil {
		return fmt.Errorf("creating syscall monitor: %w", err)
	}
	if m.SyscallCallback != nil {
		m.syscallMonitor.SetCallback(m.SyscallCallback)
	}
	if m.LostCallback != nil {
		m.syscallMonitor.SetLostCallback(func(count uint64) {
			m.LostCallback(LostEvent{Type: "syscall", Count: count})
		})
	}
	if err := m.syscallMonitor.Start(); err != nil {
		m.syscallMonitor.Close()
		return fmt.Errorf("starting syscall monitor: %w", err)
	}

	m.tcpMonitor, err = NewTcpStateMonitor()
	if err != nil {
		m.syscallMonitor.Close()
		return fmt.Errorf("creating tcp monitor: %w", err)
	}
	if m.TcpCallback != nil {
		m.tcpMonitor.SetCallback(m.TcpCallback)
	}
	if m.LostCallback != nil {
		m.tcpMonitor.SetLostCallback(func(count uint64) {
			m.LostCallback(LostEvent{Type: "tcp_state", Count: count})
		})
	}
	if err := m.tcpMonitor.Start(); err != nil {
		m.tcpMonitor.Close()
		m.syscallMonitor.Close()
		return fmt.Errorf("starting tcp monitor: %w", err)
	}

	m.fsioMonitor, err = NewFsIOMonitor()
	if err != nil {
		m.tcpMonitor.Close()
		m.syscallMonitor.Close()
		return fmt.Errorf("creating fsio monitor: %w", err)
	}
	if m.IoCallback != nil {
		m.fsioMonitor.SetCallback(m.IoCallback)
	}
	if m.LostCallback != nil {
		m.fsioMonitor.SetLostCallback(func(count uint64) {
			m.LostCallback(LostEvent{Type: "fs_io", Count: count})
		})
	}
	if err := m.fsioMonitor.Start(); err != nil {
		m.fsioMonitor.Close()
		m.tcpMonitor.Close()
		m.syscallMonitor.Close()
		return fmt.Errorf("starting fsio monitor: %w", err)
	}

	if m.EnableCPUFlame {
		m.cpuFlameMonitor, err = NewCPUFlameMonitor()
		if err != nil {
			m.fsioMonitor.Close()
			m.tcpMonitor.Close()
			m.syscallMonitor.Close()
			return fmt.Errorf("creating cpu flame monitor: %w", err)
		}
		if m.LostCallback != nil {
			// CPU flame 的 lost 由 monitor 内部统计，不通过 callback
		}
		if err := m.cpuFlameMonitor.Start(); err != nil {
			m.cpuFlameMonitor.Close()
			m.fsioMonitor.Close()
			m.tcpMonitor.Close()
			m.syscallMonitor.Close()
			return fmt.Errorf("starting cpu flame monitor: %w", err)
		}
	}

	m.running = true
	return nil
}

func (m *MonitorManager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running {
		return nil
	}

	var firstErr error

	if m.cpuFlameMonitor != nil {
		if err := m.cpuFlameMonitor.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.fsioMonitor != nil {
		if err := m.fsioMonitor.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.tcpMonitor != nil {
		if err := m.tcpMonitor.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.syscallMonitor != nil {
		if err := m.syscallMonitor.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	m.running = false
	return firstErr
}

func (m *MonitorManager) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

func (m *MonitorManager) GetLostStats() map[string]uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := make(map[string]uint64)
	if m.syscallMonitor != nil {
		stats["syscall"] = m.syscallMonitor.GetLostCount()
	}
	if m.tcpMonitor != nil {
		stats["tcp_state"] = m.tcpMonitor.GetLostCount()
	}
	if m.fsioMonitor != nil {
		stats["fs_io"] = m.fsioMonitor.GetLostCount()
	}
	return stats
}

func (m *MonitorManager) GetTcpConnections() ([]TcpConnInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.tcpMonitor == nil {
		return nil, fmt.Errorf("tcp monitor not running")
	}
	return m.tcpMonitor.GetActiveConnections()
}

func (m *MonitorManager) GetTcpConnectionCount() (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.tcpMonitor == nil {
		return 0, fmt.Errorf("tcp monitor not running")
	}
	return m.tcpMonitor.GetConnectionCount()
}

func (m *MonitorManager) GetFlameGraph() (*FlameGraphData, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.cpuFlameMonitor == nil {
		return nil, fmt.Errorf("cpu flame monitor not running")
	}
	return m.cpuFlameMonitor.GetFlameGraph(), nil
}

func (m *MonitorManager) ResetFlameCounts() error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.cpuFlameMonitor == nil {
		return fmt.Errorf("cpu flame monitor not running")
	}
	return m.cpuFlameMonitor.ResetCounts()
}

func (m *MonitorManager) GetFlameLostCount() (uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.cpuFlameMonitor == nil {
		return 0, fmt.Errorf("cpu flame monitor not running")
	}
	return m.cpuFlameMonitor.GetLostCount(), nil
}
