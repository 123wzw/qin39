package ebpf

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang cpuFlame ../../ebpf/cpu_flame.bpf.c -- -I../../ebpf

type CPUFlameMonitor struct {
	objs         cpuFlameObjects
	links        []link.Link
	sampleRate   int
	pollInterval time.Duration

	kallsyms map[uint64]string
	ksymAddrs []uint64

	mu       sync.RWMutex
	lastData *FlameGraphData
	lostCount uint64

	running  bool
	stopChan chan struct{}
	doneChan chan struct{}
}

type flameKey struct {
	PID           uint32
	KernelStackID uint32
	UserStackID   uint32
	Comm          [16]byte
	Padding       [4]byte
}

func NewCPUFlameMonitor() (*CPUFlameMonitor, error) {
	m := &CPUFlameMonitor{
		sampleRate:   99,
		pollInterval: 2 * time.Second,
		stopChan:     make(chan struct{}),
		doneChan:     make(chan struct{}),
	}

	spec, err := loadCPUFlame()
	if err != nil {
		return nil, fmt.Errorf("loading cpu flame bpf: %w", err)
	}

	if err := spec.LoadAndAssign(&m.objs, &ebpf.CollectionOptions{}); err != nil {
		return nil, fmt.Errorf("loading cpu flame objects: %w", err)
	}

	if err := m.loadKallsyms(); err != nil {
		m.objs.Close()
		return nil, fmt.Errorf("load kallsyms: %w", err)
	}

	return m, nil
}

func (m *CPUFlameMonitor) loadKallsyms() error {
	m.kallsyms = make(map[uint64]string)

	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}

		var addr uint64
		if _, err := fmt.Sscanf(fields[0], "%x", &addr); err != nil {
			continue
		}

		symType := fields[1]
		if symType == "t" || symType == "T" || symType == "W" {
			m.kallsyms[addr] = fields[2]
			m.ksymAddrs = append(m.ksymAddrs, addr)
		}
	}

	sort.Slice(m.ksymAddrs, func(i, j int) bool {
		return m.ksymAddrs[i] < m.ksymAddrs[j]
	})

	return scanner.Err()
}

func (m *CPUFlameMonitor) resolveKernelSymbol(addr uint64) string {
	if addr == 0 {
		return ""
	}

	idx := sort.Search(len(m.ksymAddrs), func(i int) bool {
		return m.ksymAddrs[i] > addr
	})

	if idx == 0 {
		return fmt.Sprintf("0x%x", addr)
	}

	symAddr := m.ksymAddrs[idx-1]
	if symName, ok := m.kallsyms[symAddr]; ok {
		offset := addr - symAddr
		if offset == 0 {
			return symName
		}
		return fmt.Sprintf("%s+0x%x", symName, offset)
	}

	return fmt.Sprintf("0x%x", addr)
}

func (m *CPUFlameMonitor) Start() error {
	numCPU, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("get cpu count: %w", err)
	}

	for cpu := 0; cpu < numCPU; cpu++ {
		evt, err := link.PerfEvent(
			cpu,
			link.PerfEventConfig{
				Type:      unix.PERF_TYPE_SOFTWARE,
				Config:    unix.PERF_COUNT_SW_CPU_CLOCK,
				Sample:    uint64(m.sampleRate),
				Frequency: true,
			},
			m.objs.ProfileCPU,
		)
		if err != nil {
			m.cleanupLinks()
			return fmt.Errorf("attach perf event cpu %d: %w", cpu, err)
		}
		m.links = append(m.links, evt)
	}

	m.running = true
	go m.pollLoop()

	return nil
}

func (m *CPUFlameMonitor) cleanupLinks() {
	for _, l := range m.links {
		l.Close()
	}
	m.links = nil
}

func (m *CPUFlameMonitor) pollLoop() {
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()
	defer close(m.doneChan)

	for {
		select {
		case <-ticker.C:
			m.collectAndBuild()
		case <-m.stopChan:
			m.collectAndBuild()
			return
		}
	}
}

func (m *CPUFlameMonitor) collectAndBuild() {
	samples, err := m.collectSamples()
	if err != nil {
		return
	}

	lost, _ := m.getLostCount()
	m.lostCount = lost

	data := m.buildFlameGraph(samples)

	m.mu.Lock()
	m.lastData = data
	m.mu.Unlock()
}

func (m *CPUFlameMonitor) collectSamples() ([]StackSample, error) {
	var samples []StackSample

	var key flameKey
	var count uint64

	iter := m.objs.FlameCounts.Iterate()
	for iter.Next(unsafe.Pointer(&key), unsafe.Pointer(&count)) {
		comm := strings.TrimRight(string(key.Comm[:]), "\x00")
		samples = append(samples, StackSample{
			PID:           key.PID,
			Comm:          comm,
			KernelStackID: int32(key.KernelStackID),
			UserStackID:   int32(key.UserStackID),
			Count:         count,
		})
	}

	if err := iter.Err(); err != nil {
		return nil, err
	}

	return samples, nil
}

func (m *CPUFlameMonitor) getLostCount() (uint64, error) {
	var zero uint32 = 0
	var lost uint64

	err := m.objs.FlameLost.Lookup(unsafe.Pointer(&zero), unsafe.Pointer(&lost))
	if err != nil {
		return 0, err
	}

	return lost, nil
}

func (m *CPUFlameMonitor) getStack(stackID int32) ([]uint64, error) {
	if stackID < 0 {
		return nil, fmt.Errorf("invalid stack id")
	}

	var stack [127]uint64
	err := m.objs.StackTraces.Lookup(uint32(stackID), unsafe.Pointer(&stack))
	if err != nil {
		return nil, err
	}

	var depth int
	for depth = 0; depth < 127 && stack[depth] != 0; depth++ {
	}

	return stack[:depth], nil
}

func (m *CPUFlameMonitor) buildFlameGraph(samples []StackSample) *FlameGraphData {
	root := &FlameNode{Name: "all"}

	aggregated := make(map[string]int64)
	var total int64

	for _, s := range samples {
		kernelStack, err := m.getStack(s.KernelStackID)
		userStack, _ := m.getStack(s.UserStackID)

		if err != nil && len(userStack) == 0 {
			continue
		}

		var frames []string

		frames = append(frames, s.Comm)

		for i := len(userStack) - 1; i >= 0; i-- {
			addr := userStack[i]
			sym := fmt.Sprintf("[user] 0x%x", addr)
			frames = append(frames, sym)
		}

		for i := len(kernelStack) - 1; i >= 0; i-- {
			sym := m.resolveKernelSymbol(kernelStack[i])
			if sym != "" {
				frames = append(frames, sym)
			}
		}

		if len(frames) == 0 {
			continue
		}

		key := strings.Join(frames, ";")
		aggregated[key] += int64(s.Count)
		total += int64(s.Count)
	}

	for stackKey, count := range aggregated {
		frames := strings.Split(stackKey, ";")
		addStackToTree(root, frames, count)
	}

	return &FlameGraphData{
		Root:        root,
		SampleCount: total,
		Timestamp:   time.Now(),
	}
}

func addStackToTree(root *FlameNode, frames []string, count int64) {
	current := root
	current.Value += count

	for _, frame := range frames {
		var child *FlameNode
		for _, c := range current.Children {
			if c.Name == frame {
				child = c
				break
			}
		}

		if child == nil {
			child = &FlameNode{Name: frame}
			current.Children = append(current.Children, child)
		}

		child.Value += count
		current = child
	}
}

func (m *CPUFlameMonitor) GetFlameGraph() *FlameGraphData {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.lastData == nil {
		return &FlameGraphData{
			Root:        &FlameNode{Name: "all", Value: 0, Children: nil},
			SampleCount: 0,
			Timestamp:   time.Now(),
		}
	}

	return m.lastData
}

func (m *CPUFlameMonitor) GetLostCount() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lostCount
}

func (m *CPUFlameMonitor) ResetCounts() error {
	if m.objs.FlameCounts == nil {
		return nil
	}

	var key flameKey
	keys := []flameKey{}

	iter := m.objs.FlameCounts.Iterate()
	for iter.Next(unsafe.Pointer(&key), nil) {
		keys = append(keys, key)
	}
	if err := iter.Err(); err != nil {
		return err
	}

	for _, k := range keys {
		m.objs.FlameCounts.Delete(unsafe.Pointer(&k))
	}

	return nil
}

func (m *CPUFlameMonitor) Stop() {
	if !m.running {
		return
	}
	m.running = false
	close(m.stopChan)
	<-m.doneChan
}

func (m *CPUFlameMonitor) Close() {
	m.Stop()
	m.cleanupLinks()
	m.objs.Close()
}
