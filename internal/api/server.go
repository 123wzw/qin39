package api

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	ebpfpkg "ebpf-monitor/internal/ebpf"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type Server struct {
	router      *gin.Engine
	manager     *ebpfpkg.MonitorManager
	mu          sync.RWMutex
	clients     map[*websocket.Conn]bool
	syscallBuf  []ebpfpkg.SyscallEvent
	tcpBuf      []ebpfpkg.TcpStateEvent
	ioBuf       []ebpfpkg.IOEvent
	lostStats   map[string]uint64
	bufSize     int
}

func NewServer(manager *ebpfpkg.MonitorManager) *Server {
	s := &Server{
		router:    gin.Default(),
		manager:   manager,
		clients:   make(map[*websocket.Conn]bool),
		lostStats: make(map[string]uint64),
		bufSize:   1000,
	}

	s.setupRoutes()
	return s
}

func (s *Server) setupRoutes() {
	s.router.GET("/api/health", s.healthHandler)
	s.router.GET("/api/stats", s.getStats)
	s.router.GET("/api/syscalls", s.getSyscalls)
	s.router.GET("/api/tcp-states", s.getTcpStates)
	s.router.GET("/api/tcp-connections", s.getTcpConnections)
	s.router.GET("/api/io-events", s.getIoEvents)
	s.router.GET("/api/lost", s.getLostStats)
	s.router.GET("/api/flamegraph", s.getFlameGraph)
	s.router.POST("/api/flamegraph/reset", s.resetFlameGraph)
	s.router.GET("/ws", s.websocketHandler)
	s.router.Static("/", "./web/dist")
}

func (s *Server) healthHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":   "ok",
		"running":  s.manager.IsRunning(),
	})
}

func (s *Server) getStats(c *gin.Context) {
	lost := s.GetLostStats()
	connCount, _ := s.manager.GetTcpConnectionCount()

	c.JSON(http.StatusOK, gin.H{
		"running":         s.manager.IsRunning(),
		"lost_events":     lost,
		"tcp_connections": connCount,
	})
}

func (s *Server) getSyscalls(c *gin.Context) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c.JSON(http.StatusOK, s.syscallBuf)
}

func (s *Server) getTcpStates(c *gin.Context) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c.JSON(http.StatusOK, s.tcpBuf)
}

func (s *Server) getTcpConnections(c *gin.Context) {
	conns, err := s.manager.GetTcpConnections()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, conns)
}

func (s *Server) getIoEvents(c *gin.Context) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c.JSON(http.StatusOK, s.ioBuf)
}

func (s *Server) getLostStats(c *gin.Context) {
	c.JSON(http.StatusOK, s.GetLostStats())
}

func (s *Server) getFlameGraph(c *gin.Context) {
	data, err := s.manager.GetFlameGraph()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, data)
}

func (s *Server) resetFlameGraph(c *gin.Context) {
	if err := s.manager.ResetFlameCounts(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (s *Server) GetLostStats() map[string]uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]uint64)
	for k, v := range s.lostStats {
		result[k] = v
	}
	return result
}

func (s *Server) websocketHandler(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	s.mu.Lock()
	s.clients[conn] = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, conn)
		s.mu.Unlock()
	}()

	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

func (s *Server) OnSyscallEvent(event ebpfpkg.SyscallEvent) {
	s.mu.Lock()
	s.syscallBuf = append(s.syscallBuf, event)
	if len(s.syscallBuf) > s.bufSize {
		s.syscallBuf = s.syscallBuf[len(s.syscallBuf)-s.bufSize:]
	}
	s.mu.Unlock()

	s.broadcast("syscall", event)
}

func (s *Server) OnTcpStateEvent(event ebpfpkg.TcpStateEvent) {
	s.mu.Lock()
	s.tcpBuf = append(s.tcpBuf, event)
	if len(s.tcpBuf) > s.bufSize {
		s.tcpBuf = s.tcpBuf[len(s.tcpBuf)-s.bufSize:]
	}
	s.mu.Unlock()

	s.broadcast("tcp_state", event)
}

func (s *Server) OnIoEvent(event ebpfpkg.IOEvent) {
	s.mu.Lock()
	s.ioBuf = append(s.ioBuf, event)
	if len(s.ioBuf) > s.bufSize {
		s.ioBuf = s.ioBuf[len(s.ioBuf)-s.bufSize:]
	}
	s.mu.Unlock()

	s.broadcast("io_event", event)
}

func (s *Server) OnLostEvent(event ebpfpkg.LostEvent) {
	s.mu.Lock()
	s.lostStats[event.Type] += event.Count
	s.mu.Unlock()

	s.broadcast("lost_event", event)
}

type wsMessage struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}

func (s *Server) broadcast(msgType string, data interface{}) {
	msg := wsMessage{
		Type: msgType,
		Data: data,
	}

	msgJSON, err := json.Marshal(msg)
	if err != nil {
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for conn := range s.clients {
		conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
		if err := conn.WriteMessage(websocket.TextMessage, msgJSON); err != nil {
			conn.Close()
			delete(s.clients, conn)
		}
	}
}

func (s *Server) Run(addr string) error {
	return s.router.Run(addr)
}
