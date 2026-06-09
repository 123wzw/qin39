import { useEffect, useRef, useState, useMemo } from 'react'
import * as d3 from 'd3'

function FlameGraph({ data }) {
  const svgRef = useRef(null)
  const containerRef = useRef(null)
  const [search, setSearch] = useState('')
  const [hoverInfo, setHoverInfo] = useState(null)
  const [currentRoot, setCurrentRoot] = useState(null)

  const root = useMemo(() => {
    if (!data || !data.root) return null
    return d3.hierarchy(data.root).sum(d => d.value || 0)
  }, [data])

  useEffect(() => {
    if (root) {
      setCurrentRoot(root)
    }
  }, [root])

  useEffect(() => {
    if (!currentRoot || !containerRef.current) return

    const container = containerRef.current
    const width = container.clientWidth
    const barHeight = 20
    const height = Math.min(500, (currentRoot.height + 2) * barHeight + 40)

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    svg.selectAll('*').remove()

    const x = d3.scaleLinear()
      .domain([0, currentRoot.value])
      .range([0, width])

    const nodes = currentRoot.descendants()

    const color = d3.scaleOrdinal()
      .range([
        '#ff6b6b', '#4ecdc4', '#45b7d1', '#96ceb4',
        '#feca57', '#ff9ff3', '#54a0ff', '#5f27cd',
        '#00d2d3', '#ff6b6b', '#48dbfb', '#1dd1a1',
        '#feca57', '#ff9ff3', '#54a0ff', '#5f27cd',
      ])

    const getColor = (d) => {
      if (search && d.data.name.toLowerCase().includes(search.toLowerCase())) {
        return '#e74c3c'
      }
      const hash = d.data.name.split('').reduce((a, b) => {
        a = ((a << 5) - a + b.charCodeAt(0)
        return a & a
      }, 0)
      const idx = Math.abs(hash) % 16
      return d3.rgb(color(idx)).darker(0.2 + (d.depth % 3) * 0.1)
    }

    const g = svg.append('g')
      .attr('transform', 'translate(0, 20)')

    g.selectAll('rect')
      .data(nodes.filter(d => d.depth > 0))
      .join('rect')
      .attr('x', d => x(d.x0))
      .attr('y', d => (currentRoot.height - d.depth + 1) * barHeight)
      .attr('width', d => Math.max(1, x(d.x1) - x(d.x0) - 1)
      .attr('height', barHeight - 1)
      .attr('fill', getColor)
      .attr('rx', 2)
      .style('cursor', 'pointer')
      .on('mouseenter', (event, d) => {
        const percent = ((d.value / currentRoot.value) * 100
        setHoverInfo({
          name: d.data.name,
          value: d.value,
          percent: percent.toFixed(2),
          depth: d.depth,
          x: event.clientX,
          y: event.clientY,
        })
        d3.select(event.currentTarget)
          .transition()
          .attr('stroke', '#fff')
          .attr('stroke-width', 2)
      })
      .on('mouseleave', (event) => {
        setHoverInfo(null)
        d3.select(event.currentTarget)
          .transition()
          .attr('stroke', 'none')
          .attr('stroke-width', 0)
      })
      .on('click', (event, d) => {
        event.stopPropagation()
        const newRoot = d3.hierarchy(d.data).sum(dd => dd.value || 0)
        setCurrentRoot(newRoot)
      })

    g.selectAll('text')
      .data(nodes.filter(d => d.depth > 0 && x(d.x1) - x(d.x0) > 40))
      .join('text')
      .attr('x', d => x(d.x0) + 4)
      .attr('y', d => (currentRoot.height - d.depth + 1) * barHeight + barHeight / 2)
      .attr('dy', '0.35em')
      .attr('pointer-events', 'none')
      .style('font-size', '11px')
      .style('fill', '#fff')
      .style('text-shadow', '0 1px 2px rgba(0,0,0,0.5)')
      .each(function(d) {
        const text = d3.select(this)
        const fullName = d.data.name
        const maxWidth = x(d.x1) - x(d.x0) - 8

        text.text(fullName)
        if (this.getComputedTextLength() > maxWidth) {
          let truncated = fullName
          while (this.getComputedTextLength() > maxWidth && truncated.length > 3) {
            truncated = truncated.slice(0, -1)
            text.text(truncated + '…')
          }
        }
      })

    svg.on('click', () => {
        if (root) {
          setCurrentRoot(root)
        }
      })

    svg.append('text')
      .attr('x', 10)
      .attr('y', 15)
      .style('font-size', '12px')
      .style('fill', '#94a3b8')
      .text(`采样数: ${data?.sampleCount || 0}  |  点击函数放大，点击空白处返回`)

  }, [currentRoot, search, data?.sampleCount])

  return (
    <div style={{ width: '100%', height: '100%', position: 'relative' }}>
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        marginBottom: 8,
      }}>
        <div style={{ fontSize: '12px', color: '#94a3b8' }}>
          CPU 火焰图
        </div>
        <input
          type="text"
          placeholder="搜索函数名..."
          value={search}
          onChange={e => setSearch(e.target.value)}
          style={{
            background: '#334155',
            color: '#e2e8f0',
            border: '1px solid #475569',
            borderRadius: 4,
            padding: '4px 8px',
            fontSize: '12px',
            width: 180,
          }}
        />
      </div>
      <div
        ref={containerRef}
        style={{ width: '100%', height: 'calc(100% - 32px)', overflow: 'auto' }}
      >
        <svg ref={svgRef} style={{ display: 'block' }}></svg>
      </div>
      {hoverInfo && (
        <div style={{
          position: 'fixed',
          left: hoverInfo.x + 10,
          top: hoverInfo.y + 10,
          background: 'rgba(15, 23, 42, 0.95)',
          color: '#e2e8f0',
          padding: '8px 12px',
          borderRadius: 6,
          fontSize: '12px',
          pointerEvents: 'none',
          zIndex: 1000,
          border: '1px solid #475569',
          maxWidth: 300,
          wordBreak: 'break-all',
        }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>{hoverInfo.name}</div>
          <div>采样数: {hoverInfo.value}</div>
          <div>占比: {hoverInfo.percent}%</div>
          <div>栈深度: {hoverInfo.depth}</div>
        </div>
      )}
    </div>
  )
}

export default FlameGraph
