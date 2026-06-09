import { useEffect, useRef, useState } from 'react'
import * as d3 from 'd3'

function IoHistogram({ data }) {
  const svgRef = useRef(null)
  const containerRef = useRef(null)
  const [mode, setMode] = useState('all')

  useEffect(() => {
    if (!data || data.length === 0) return

    const container = containerRef.current
    const width = container.clientWidth
    const height = 280
    const margin = { top: 20, right: 20, bottom: 50, left: 50 }

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    svg.selectAll('*').remove()

    let filteredData = data
    if (mode === 'read') {
      filteredData = data.filter(d => d.RWFlag === 0)
    } else if (mode === 'write') {
      filteredData = data.filter(d => d.RWFlag === 1)
    }

    const durationsMicro = filteredData.map(d => d.Duration / 1000)

    const x = d3.scaleLog()
      .domain([1, d3.max(durationsMicro) || 1000])
      .range([margin.left, width - margin.right])

    const bins = d3.bin()
      .domain(x.domain())
      .thresholds(x.ticks(20))
      (durationsMicro)

    const y = d3.scaleLinear()
      .domain([0, d3.max(bins, d => d.length) || 1])
      .range([height - margin.bottom, margin.top])

    const g = svg.append('g')

    const colorRead = '#22d3ee'
    const colorWrite = '#f472b6'
    const colorAll = '#a78bfa'

    g.selectAll('rect')
      .data(bins)
      .join('rect')
      .attr('x', d => x(d.x0) + 1)
      .attr('width', d => Math.max(0, x(d.x1) - x(d.x0) - 1))
      .attr('y', d => y(d.length))
      .attr('height', d => y(0) - y(d.length))
      .attr('fill', mode === 'read' ? colorRead : mode === 'write' ? colorWrite : colorAll)
      .attr('rx', 2)
      .append('title')
      .text(d => `${d.x0.toFixed(0)}μs - ${d.x1.toFixed(0)}μs\n次数: ${d.length}`)

    const xAxis = g.append('g')
      .attr('transform', `translate(0,${height - margin.bottom})`)
      .call(d3.axisBottom(x).ticks(5, '~s'))
      .selectAll('text')
      .style('font-size', '11px')
      .style('fill', '#94a3b8')

    g.selectAll('.domain, .tick line')
      .style('stroke', '#334155')

    g.append('g')
      .attr('transform', `translate(${margin.left},0)`)
      .call(d3.axisLeft(y).ticks(5))
      .selectAll('text')
      .style('font-size', '11px')
      .style('fill', '#94a3b8')

    g.selectAll('.domain, .tick line')
      .style('stroke', '#334155')

    g.append('text')
      .attr('x', width / 2)
      .attr('y', height - 10)
      .attr('text-anchor', 'middle')
      .style('font-size', '12px')
      .style('fill', '#94a3b8')
      .text('延迟 (μs)')

    g.append('text')
      .attr('transform', 'rotate(-90)')
      .attr('x', -height / 2)
      .attr('y', 15)
      .attr('text-anchor', 'middle')
      .style('font-size', '12px')
      .style('fill', '#94a3b8')
      .text('次数')

    const readCount = data.filter(d => d.RWFlag === 0).length
    const writeCount = data.filter(d => d.RWFlag === 1).length

    const legend = g.append('g')
      .attr('transform', `translate(${width - margin.right - 120},${margin.top})`)

    const legends = [
      { label: 'All', value: data.length, color: colorAll, mode: 'all' },
      { label: 'Read', value: readCount, color: colorRead, mode: 'read' },
      { label: 'Write', value: writeCount, color: colorWrite, mode: 'write' },
    ]

    legends.forEach((item, i) => {
      const row = legend.append('g')
        .attr('transform', `translate(0,${i * 22})`)
        .style('cursor', 'pointer')
        .on('click', () => setMode(item.mode))

      row.append('rect')
        .attr('width', 12)
        .attr('height', 12)
        .attr('rx', 2)
        .attr('fill', item.color)
        .attr('opacity', mode === item.mode ? 1 : 0.5)

      row.append('text')
        .attr('x', 18)
        .attr('y', 10)
        .style('font-size', '11px')
        .style('fill', mode === item.mode ? '#e2e8f0' : '#64748b')
        .text(`${item.label} (${item.value})`)
    })

  }, [data, mode])

  return (
    <div ref={containerRef} style={{ width: '100%', height: '100%' }}>
      <svg ref={svgRef}></svg>
    </div>
  )
}

export default IoHistogram
