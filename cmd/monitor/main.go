package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"ebpf-monitor/internal/api"
	ebpfpkg "ebpf-monitor/internal/ebpf"
	"ebpf-monitor/internal/influxdb"
)

func main() {
	var (
		listenAddr    = flag.String("addr", ":8080", "HTTP listen address")
		influxURL     = flag.String("influx-url", "http://localhost:8086", "InfluxDB URL")
		influxToken   = flag.String("influx-token", "", "InfluxDB token")
		influxOrg     = flag.String("influx-org", "ebpf-monitor", "InfluxDB org")
		influxBucket  = flag.String("influx-bucket", "metrics", "InfluxDB bucket")
		enableInflux  = flag.Bool("enable-influx", false, "Enable InfluxDB writer")
		enableFlame   = flag.Bool("enable-flame", true, "Enable CPU flame graph profiler")
	)
	flag.Parse()

	manager := ebpfpkg.NewMonitorManager()
	manager.EnableCPUFlame = *enableFlame

	server := api.NewServer(manager)

	var influxWriter *influxdb.Writer
	if *enableInflux {
		var err error
		influxWriter, err = influxdb.NewWriter(influxdb.Config{
			URL:    *influxURL,
			Token:  *influxToken,
			Org:    *influxOrg,
			Bucket: *influxBucket,
		})
		if err != nil {
			log.Fatalf("Failed to create InfluxDB writer: %v", err)
		}
		defer influxWriter.Close()
		log.Println("InfluxDB writer enabled")
	}

	manager.SyscallCallback = func(event ebpfpkg.SyscallEvent) {
		server.OnSyscallEvent(event)
		if influxWriter != nil {
			influxWriter.WriteSyscallLatency(event.PID, event.TID, event.Comm, event.SyscallID, event.Duration)
		}
	}

	manager.TcpCallback = func(event ebpfpkg.TcpStateEvent) {
		server.OnTcpStateEvent(event)
		if influxWriter != nil {
			influxWriter.WriteTcpState(event.PID, event.Comm, event.OldState, event.NewState,
				event.SAddr, event.DAddr, event.SPort, event.DPort)
		}
	}

	manager.IoCallback = func(event ebpfpkg.IOEvent) {
		server.OnIoEvent(event)
		if influxWriter != nil {
			influxWriter.WriteFsIO(event.PID, event.Comm, event.RWFlag, event.Duration, event.Bytes)
		}
	}

	manager.LostCallback = func(event ebpfpkg.LostEvent) {
		server.OnLostEvent(event)
		log.Printf("WARNING: Lost %d %s events (buffer overflow)", event.Count, event.Type)
	}

	if err := manager.Start(); err != nil {
		log.Fatalf("Failed to start eBPF monitors: %v", err)
	}
	defer manager.Stop()
	log.Println("eBPF monitors started successfully")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("HTTP server starting on %s", *listenAddr)
		if err := server.Run(*listenAddr); err != nil {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	fmt.Println("eBPF Monitor Platform running. Press Ctrl+C to stop.")
	<-sigChan
	fmt.Println("\nShutting down...")

	lostStats := manager.GetLostStats()
	fmt.Println("\n=== Final Statistics ===")
	for k, v := range lostStats {
		fmt.Printf("  %s lost events: %d\n", k, v)
	}
}
