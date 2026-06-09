import { useState, useEffect, useCallback, useRef } from 'react'
import SyscallHeatmap from './components/SyscallHeatmap.jsx'
import TcpStateDiagram from './components/TcpStateDiagram.jsx'
import IoHistogram from './components/IoHistogram.jsx'
import FlameGraph from './components/FlameGraph.jsx'

const SYSCALL_NAMES = {
  0: 'read', 1: 'write', 2: 'open', 3: 'close', 9: 'mmap',
  10: 'mprotect', 12: 'brk', 16: 'ioctl', 19: 'readv', 20: 'writev',
  32: 'dup', 33: 'dup2', 41: 'socket', 42: 'connect', 43: 'accept',
  44: 'sendto', 45: 'recvfrom', 49: 'bind', 50: 'listen', 56: 'clone',
  57: 'fork', 59: 'execve', 60: 'exit', 62: 'kill', 72: 'fcntl',
  79: 'getcwd', 80: 'chdir', 83: 'mkdir', 85: 'creat', 86: 'link',
  87: 'unlink', 88: 'symlink', 89: 'mkdir', 91: 'chmod', 92: 'chown',
  200: 'getpid', 201: 'syslog', 202: 'getuid', 204: 'geteuid',
  234: 'tgkill', 257: 'openat', 258: 'mkdirat', 260: 'fchownat',
  262: 'fstatat', 263: 'unlinkat', 264: 'renameat', 265: 'linkat',
  266: 'symlinkat', 271: 'epoll_create', 277: 'utimensat',
  281: 'epoll_pwait', 288: 'accept4', 290: 'eventfd2',
  293: 'pipe2', 318: 'getrandom',
}

const TCP_STATE_NAMES = {
  1: 'ESTABLISHED', 2: 'SYN_SENT', 3: 'SYN_RECV', 4: 'FIN_WAIT1',
  5: 'FIN_WAIT2', 6: 'TIME_WAIT', 7: 'CLOSE', 8: 'CLOSE_WAIT',
  9: 'LAST_ACK', 10: 'LISTEN', 11: 'CLOSING',
}

const TABS = [
  { id: 'heatmap', label: '系统调用热力图' },
  { id: 'tcp', label: 'TCP 状态机' },
  { id: 'io', label: 'IO 延迟分布' },
  { id: 'flame', label: 'CPU 火焰图' },
]

function App() {
  const [syscallEvents, setSyscallEvents] = useState([])
  const [tcpEvents, setTcpEvents] = useState([])
  const [ioEvents, setIoEvents] = useState([])
  const [flameData, setFlameData] = useState(null)
  const [connected, setConnected] = useState(false)
  const [activeTab, setActiveTab] = useState('heatmap')
  const flameIntervalRef = useRef(null)

  const handleMessage = useCallback((event) => {
    const data = JSON.parse(event.data)

    switch (data.type) {
      case 'syscall':
        setSyscallEvents(prev => {
          const ev = { ...data.data, syscallName: SYSCALL_NAMES[data.data.SyscallID] || `sys_${data.data.SyscallID}` }
          const next = [...prev, ev]
          return next.slice(-500)
        })
        break
      case 'tcp_state':
        setTcpEvents(prev => {
          const ev = {
            ...data.data,
            oldStateName: TCP_STATE_NAMES[data.data.OldState] || `STATE_${data.data.OldState}`,
            newStateName: TCP_STATE_NAMES[data.data.NewState] || `STATE_${data.data.NewState}`,
          }
          const next = [...prev, ev]
          return next.slice(-200)
        })
        break
      case 'io_event':
        setIoEvents(prev => {
          const next = [...prev, data.data]
          return next.slice(-300)
        })
        break
      default:
        break
    }
  }, [])

  useEffect(() => {
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsUrl = `${wsProto}//${window.location.host}/ws`
    const ws = new WebSocket(wsUrl)

    ws.onopen = () => {
      setConnected(true)
      console.log('WebSocket connected')
    }

    ws.onmessage = handleMessage

    ws.onclose = () => {
      setConnected(false)
      console.log('WebSocket disconnected')
    }

    ws.onerror = (err) => {
      console.error('WebSocket error:', err)
    }

    return () => {
      ws.close()
    }
  }, [handleMessage])

  const fetchFlameGraph = useCallback(async () => {
    try {
      const res = await fetch('/api/flamegraph')
      if (res.ok) {
        const data = await res.json()
        setFlameData(data)
      }
    } catch (err) {
      console.error('Fetch flame graph failed:', err)
    }
  }, [])

  useEffect(() => {
    if (activeTab === 'flame') {
      fetchFlameGraph()
      flameIntervalRef.current = setInterval(fetchFlameGraph, 2000)
    } else {
      if (flameIntervalRef.current) {
        clearInterval(flameIntervalRef.current)
        flameIntervalRef.current = null
      }
    }

    return () => {
      if (flameIntervalRef.current) {
        clearInterval(flameIntervalRef.current)
      }
    }
  }, [activeTab, fetchFlameGraph])

  return (
    <div className="app">
      <div className="app-header">
        <h1>eBPF 系统监控平台</h1>
        <p>基于 eBPF 的内核态性能数据采集与实时可视化</p>
      </div>

      <div className="tabs">
        {TABS.map(tab => (
          <button
            key={tab.id}
            className={`tab-btn ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
        <span className={`status-badge ${connected ? 'status-live' : ''}`}>
          {connected ? '● 实时' : '● 离线'}
        </span>
      </div>

      <div className="dashboard">
        {activeTab === 'heatmap' && (
          <div className="card full-width">
            <div className="card-header">
              <h2>系统调用延迟热力图</h2>
              <span className="event-count">{syscallEvents.length} 事件</span>
            </div>
            <div className="chart-container">
              <SyscallHeatmap data={syscallEvents} />
            </div>
          </div>
        )}

        {activeTab === 'tcp' && (
          <div className="card full-width">
            <div className="card-header">
              <h2>TCP 连接状态机</h2>
              <span className="event-count">{tcpEvents.length} 事件</span>
            </div>
            <div className="chart-container">
              <TcpStateDiagram events={tcpEvents} />
            </div>
          </div>
        )}

        {activeTab === 'io' && (
          <div className="card full-width">
            <div className="card-header">
              <h2>IO 延迟分布直方图</h2>
              <span className="event-count">{ioEvents.length} 事件</span>
            </div>
            <div className="chart-container">
              <IoHistogram data={ioEvents} />
            </div>
          </div>
        )}

        {activeTab === 'flame' && (
          <div className="card full-width">
            <div className="card-header">
              <h2>CPU 火焰图</h2>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <span className="event-count">
                  {flameData?.sample_count || 0} 采样
                </span>
                <button
                  className="reset-btn"
                  onClick={async () => {
                    await fetch('/api/flamegraph/reset', { method: 'POST' })
                    fetchFlameGraph()
                  }}
                >
                  重置
                </button>
              </div>
            </div>
            <div className="chart-container">
              <FlameGraph data={flameData} />
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

export default App
