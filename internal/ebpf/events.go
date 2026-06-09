package ebpf

import "time"

type SyscallEvent struct {
	PID         uint32
	TID         uint32
	Comm        string
	SyscallID   uint32
	Duration    time.Duration
	Timestamp   time.Time
}

type TcpStateEvent struct {
	PID        uint32
	Comm       string
	SockAddr   uint64
	OldState   uint8
	NewState   uint8
	SPort      uint16
	DPort      uint16
	SAddr      uint32
	DAddr      uint32
	Timestamp  time.Time
}

type IOEvent struct {
	PID        uint32
	Comm       string
	RWFlag     uint8
	Duration   time.Duration
	Bytes      int64
	Timestamp  time.Time
}

type TcpConnInfo struct {
	SockAddr  uint64
	State     uint8
	LastSeen  time.Time
	PID       uint32
	Comm      string
	SPort     uint16
	DPort     uint16
	SAddr     uint32
	DAddr     uint32
}

var TcpStateNames = map[uint8]string{
	1:  "TCP_ESTABLISHED",
	2:  "TCP_SYN_SENT",
	3:  "TCP_SYN_RECV",
	4:  "TCP_FIN_WAIT1",
	5:  "TCP_FIN_WAIT2",
	6:  "TCP_TIME_WAIT",
	7:  "TCP_CLOSE",
	8:  "TCP_CLOSE_WAIT",
	9:  "TCP_LAST_ACK",
	10: "TCP_LISTEN",
	11: "TCP_CLOSING",
}

const (
	IORead  = 0
	IOWrite = 1
)

type FlameNode struct {
	Name     string       `json:"name"`
	Value    int64        `json:"value"`
	Children []*FlameNode `json:"children,omitempty"`
}

type FlameGraphData struct {
	Root      *FlameNode `json:"root"`
	SampleCount int64    `json:"sample_count"`
	Timestamp time.Time  `json:"timestamp"`
}

type StackSample struct {
	PID           uint32
	Comm          string
	KernelStackID int32
	UserStackID   int32
	Count         uint64
}
