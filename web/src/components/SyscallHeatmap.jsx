import { useEffect, useRef, useMemo, useState, useCallback } from 'react'
import * as d3 from 'd3'

function SyscallHeatmap({ data }) {
  const svgRef = useRef(null)
  const containerRef = useRef(null)
  const rafIdRef = useRef(null)
  const pendingDataRef = useRef(null)
  const [topN, setTopN] = useState(10)

  const aggregated = useMemo(() => {
    if (!data || data.length === 0) return { data: [], maxLatency: 0 }

    const map = new Map()
    let maxLat = 0

    for (let i = 0; i < data.length; i++) {
      const d = data[i]
      const key = `${d.Comm}|${d.syscallName}`
      const existing = map.get(key)
      if (existing) {
        existing.count++
        existing.sum += d.Duration / 1000
        if (d.Duration / 1000 > existing.max) {
          existing.max = d.Duration / 1000
        }
      } else {
        map.set(key, {
          process: d.Comm,
          syscall: d.syscallName,
          count: 1,
          sum: d.Duration / 1000,
          max: d.Duration / 1000,
        })
      }
    }

    const result = Array.from(map.values()).map(d => ({
      ...d,
      avgLatency: d.sum / d.count,
    }))

    for (const d of result) {
      if (d.avgLatency > maxLat) maxLat = d.avgLatency
    }

    const procCounts = new Map()
    for (const d of result) {
      procCounts.set(d.process, (procCounts.get(d.process) || 0) + d.count)
    }
    const topProcs = Array.from(procCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, topN)
      .map(d => d[0])

    const syscallCounts = new Map()
    for (const d of result) {
      syscallCounts.set(d.syscall, (syscallCounts.get(d.syscall) || 0) + d.count)
    }
    const topSyscalls = Array.from(syscallCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 15)
      .map(d => d[0])

    const filtered = result.filter(d =>
      topProcs.includes(d.process) && topSyscalls.includes(d.syscall)
    )

    return {
      data: filtered,
      processes: topProcs,
      syscalls: topSyscalls,
      maxLatency: maxLat,
      totalCount: data.length,
    }
  }, [data, topN])

  const renderChart = useCallback(() => {
    if (!aggregated.data || aggregated.data.length === 0) return

    const container = containerRef.current
    if (!container) return

    const width = container.clientWidth
    const height = 400
    const margin = { top: 40, right: 100, bottom: 60, left: 120 }

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    svg.selectAll('*').remove()

    const { processes, syscalls, data: heatData, maxLatency } = aggregated

    const x = d3.scaleBand()
      .domain(syscalls)
      .range([margin.left, width - margin.right])
      .padding(0.05)

    const y = d3.scaleBand()
      .domain(processes)
      .range([margin.top, height - margin.bottom])
      .padding(0.05)

    const color = d3.scaleSequential()
      .domain([0, maxLatency || 1])
      .interpolator(d3.interpolateViridis)

    const g = svg.append('g')

    const dataMap = new Map(heatData.map(d => [`${d.process}|${d.syscall}`, d]))

    const gridData = []
    processes.forEach(proc => {
      syscalls.forEach(sys => {
        const key = `${proc}|${sys}`
        gridData.push({
          process: proc,
          syscall: sys,
          ...(dataMap.get(key) || { count: 0, avgLatency: 0, max: 0 }),
        })
      })
    })

    g.selectAll('rect')
      .data(gridData)
      .join('rect')
      .attr('x', d => x(d.syscall))
      .attr('y', d => y(d.process))
      .attr('width', x.bandwidth())
      .attr('height', y.bandwidth())
      .attr('fill', d => d.count > 0 ? color(d.avgLatency) : '#1e293b')
      .attr('rx', 3)
      .attr('ry', 3)
      .append('title')
      .text(d => `${d.process} - ${d.syscall}\n平均延迟: ${d.avgLatency.toFixed(2)}μs\n最大延迟: ${d.max.toFixed(2)}μs\n次数: ${d.count}`)

    g.append('g')
      .attr('transform', `translate(0,${margin.top})`)
      .call(d3.axisTop(x))
      .selectAll('text')
      .style('text-anchor', 'start')
      .attr('dx', '0.5em')
      .attr('dy', '0.25em')
      .attr('transform', 'rotate(-45)')
      .style('font-size', '11px')
      .style('fill', '#94a3b8')

    g.selectAll('.domain, .tick line')
      .style('stroke', '#334155')

    g.append('g')
      .attr('transform', `translate(${margin.left},0)`)
      .call(d3.axisLeft(y))
      .selectAll('text')
      .style('font-size', '11px')
      .style('fill', '#94a3b8')

    g.selectAll('.domain, .tick line')
      .style('stroke', '#334155')

    const legendWidth = 20
    const legendHeight = 150
    const legendX = width - margin.right + 20
    const legendY = margin.top

    const legendScale = d3.scaleLinear()
      .domain([0, maxLatency || 1])
      .range([legendHeight, 0])

    const defs = svg.append('defs')
    const gradient = defs.append('linearGradient')
      .attr('id', 'heatmap-gradient')
      .attr('x1', '0%')
      .attr('y1', '100%')
      .attr('x2', '0%')
      .attr('y2', '0%')

    for (let i = 0; i <= 10; i++) {
      gradient.append('stop')
        .attr('offset', `${i * 10}%`)
        .attr('stop-color', color((maxLatency || 1) * i / 10))
    }

    const legendSvg = svg.append('g')
      .attr('transform', `translate(${legendX},${legendY})`)

    legendSvg.append('rect')
      .attr('width', legendWidth)
      .attr('height', legendHeight)
      .style('fill', 'url(#heatmap-gradient)')

    legendSvg.append('g')
      .attr('transform', `translate(${legendWidth},0)`)
      .call(d3.axisRight(legendScale).ticks(5))
      .selectAll('text')
      .style('font-size', '10px')
      .style('fill', '#94a3b8')

    legendSvg.selectAll('.domain, .tick line')
      .style('stroke', '#334155')

    legendSvg.append('text')
      .attr('x', legendWidth / 2 + 25)
      .attr('y', -8)
      .attr('text-anchor', 'middle')
      .style('font-size', '11px')
      .style('fill', '#94a3b8')
      .text('延迟 (μs)')

    svg.append('text')
      .attr('x', margin.left)
      .attr('y', 20)
      .style('font-size', '12px')
      .style('fill', '#94a3b8')
      .text(`共 ${aggregated.totalCount} 条事件，${processes.length} 个进程，${syscalls.length} 种调用`)

  }, [aggregated])

  useEffect(() => {
    if (rafIdRef.current) {
      cancelAnimationFrame(rafIdRef.current)
    }
    pendingDataRef.current = data
    rafIdRef.current = requestAnimationFrame(() => {
      renderChart()
      rafIdRef.current = null
    })

    return () => {
      if (rafIdRef.current) {
        cancelAnimationFrame(rafIdRef.current)
      }
    }
  }, [data, renderChart])

  return (
    <div style={{ width: '100%', height: '100%' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
        <div style={{ fontSize: '12px', color: '#94a3b8' }}>
          显示 Top {topN} 活跃进程
        </div>
        <div>
          <select
            value={topN}
            onChange={e => setTopN(Number(e.target.value))}
            style={{
              background: '#334155',
              color: '#e2e8f0',
              border: '1px solid #475569',
              borderRadius: 4,
              padding: '4px 8px',
              fontSize: '12px',
            }}
          >
            <option value={5}>Top 5</option>
            <option value={10}>Top 10</option>
            <option value={20}>Top 20</option>
            <option value={50}>Top 50</option>
          </select>
        </div>
      </div>
      <div ref={containerRef} style={{ width: '100%', height: 'calc(100% - 32px)' }}>
        <svg ref={svgRef}></svg>
      </div>
    </div>
  )
}

export default SyscallHeatmap
