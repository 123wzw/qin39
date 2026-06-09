package influxdb

import (
	"context"
	"fmt"
	"sync"
	"time"

	influxdb2 "github.com/influxdata/influxdb-client-go/v2"
	"github.com/influxdata/influxdb-client-go/v2/api"
)

type Config struct {
	URL    string
	Token  string
	Org    string
	Bucket string

	BatchSize    int
	BatchTimeout time.Duration
}

type Writer struct {
	client   influxdb2.Client
	writeAPI api.WriteAPI
	config   Config
}

func NewWriter(cfg Config) (*Writer, error) {
	opts := influxdb2.DefaultOptions()
	if cfg.BatchSize > 0 {
		opts.SetBatchSize(uint(cfg.BatchSize))
	}
	if cfg.BatchTimeout > 0 {
		opts.SetFlushInterval(uint(cfg.BatchTimeout.Milliseconds()))
	}

	client := influxdb2.NewClientWithOptions(cfg.URL, cfg.Token, opts)
	writeAPI := client.WriteAPI(cfg.Org, cfg.Bucket)

	w := &Writer{
		client:   client,
		writeAPI: writeAPI,
		config:   cfg,
	}

	return w, nil
}

func (w *Writer) WriteSyscallLatency(pid, tid uint32, comm string, syscallID uint32, duration time.Duration) {
	p := influxdb2.NewPointWithMeasurement("syscall_latency").
		AddTag("comm", comm).
		AddTag("syscall_id", fmt.Sprintf("%d", syscallID)).
		AddField("pid", int64(pid)).
		AddField("tid", int64(tid)).
		AddField("duration_ns", duration.Nanoseconds()).
		SetTime(time.Now())

	w.writeAPI.WritePoint(p)
}

func (w *Writer) WriteTcpState(pid uint32, comm string, oldState, newState uint8, saddr, daddr uint32, sport, dport uint16) {
	p := influxdb2.NewPointWithMeasurement("tcp_state_change").
		AddTag("comm", comm).
		AddTag("old_state", fmt.Sprintf("%d", oldState)).
		AddTag("new_state", fmt.Sprintf("%d", newState)).
		AddField("pid", int64(pid)).
		AddField("sport", int64(sport)).
		AddField("dport", int64(dport)).
		AddField("saddr", int64(saddr)).
		AddField("daddr", int64(daddr)).
		SetTime(time.Now())

	w.writeAPI.WritePoint(p)
}

func (w *Writer) WriteFsIO(pid uint32, comm string, rwFlag uint8, duration time.Duration, bytes int64) {
	rw := "read"
	if rwFlag == 1 {
		rw = "write"
	}

	p := influxdb2.NewPointWithMeasurement("fs_io_latency").
		AddTag("comm", comm).
		AddTag("operation", rw).
		AddField("pid", int64(pid)).
		AddField("duration_ns", duration.Nanoseconds()).
		AddField("bytes", bytes).
		SetTime(time.Now())

	w.writeAPI.WritePoint(p)
}

func (w *Writer) Close() {
	w.writeAPI.Flush()
	w.client.Close()
}

func (w *Writer) Query(query string) ([]api.QueryTableResult, error) {
	queryAPI := w.client.QueryAPI(w.config.Org)
	result, err := queryAPI.Query(context.Background(), query)
	if err != nil {
		return nil, err
	}

	var results []api.QueryTableResult
	for result.Next() {
		results = append(results, *result)
	}
	if result.Err() != nil {
		return nil, result.Err()
	}

	return results, nil
}

type AggregatedSyscallStats struct {
	Comm       string
	SyscallID  uint32
	Count      int64
	AvgLatency time.Duration
	MaxLatency time.Duration
	P95Latency time.Duration
}

type SyscallAggregator struct {
	mu     sync.Mutex
	data   map[string]*AggregatedSyscallStats
	writer *Writer
	ticker *time.Ticker
	done   chan struct{}
}

func NewSyscallAggregator(w *Writer, interval time.Duration) *SyscallAggregator {
	a := &SyscallAggregator{
		data:   make(map[string]*AggregatedSyscallStats),
		writer: w,
		ticker: time.NewTicker(interval),
		done:   make(chan struct{}),
	}

	go a.loop()
	return a
}

func (a *SyscallAggregator) Add(pid, tid uint32, comm string, syscallID uint32, duration time.Duration) {
	key := fmt.Sprintf("%s|%d", comm, syscallID)

	a.mu.Lock()
	defer a.mu.Unlock()

	stat, ok := a.data[key]
	if !ok {
		stat = &AggregatedSyscallStats{
			Comm:      comm,
			SyscallID: syscallID,
		}
		a.data[key] = stat
	}

	stat.Count++
	stat.AvgLatency += (duration - stat.AvgLatency) / time.Duration(stat.Count)
	if duration > stat.MaxLatency {
		stat.MaxLatency = duration
	}
}

func (a *SyscallAggregator) loop() {
	for {
		select {
		case <-a.ticker.C:
			a.flush()
		case <-a.done:
			a.flush()
			return
		}
	}
}

func (a *SyscallAggregator) flush() {
	a.mu.Lock()
	data := a.data
	a.data = make(map[string]*AggregatedSyscallStats)
	a.mu.Unlock()

	for _, stat := range data {
		p := influxdb2.NewPointWithMeasurement("syscall_latency_agg").
			AddTag("comm", stat.Comm).
			AddTag("syscall_id", fmt.Sprintf("%d", stat.SyscallID)).
			AddField("count", stat.Count).
			AddField("avg_duration_ns", stat.AvgLatency.Nanoseconds()).
			AddField("max_duration_ns", stat.MaxLatency.Nanoseconds()).
			SetTime(time.Now())

		a.writer.writeAPI.WritePoint(p)
	}
}

func (a *SyscallAggregator) Close() {
	a.ticker.Stop()
	close(a.done)
}
