import { useEffect, useRef } from 'react'
import * as d3 from 'd3'

function TcpStateDiagram({ events }) {
  const svgRef = useRef(null)
  const containerRef = useRef(null)

  useEffect(() => {
    const container = containerRef.current
    const width = container.clientWidth
    const height = 350
    const centerX = width / 2
    const centerY = height / 2
    const radius = Math.min(width, height) / 2 - 60

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    svg.selectAll('*').remove()

    const states = [
      { id: 1, name: 'ESTABLISHED', angle: -90 },
      { id: 2, name: 'SYN_SENT', angle: -45 },
      { id: 3, name: 'SYN_RECV', angle: 0 },
      { id: 4, name: 'FIN_WAIT1', angle: 45 },
      { id: 5, name: 'FIN_WAIT2', angle: 90 },
      { id: 6, name: 'TIME_WAIT', angle: 135 },
      { id: 7, name: 'CLOSE', angle: 180 },
      { id: 8, name: 'CLOSE_WAIT', angle: -135 },
      { id: 9, name: 'LAST_ACK', angle: -90 },
      { id: 10, name: 'LISTEN', angle: -180 },
      { id: 11, name: 'CLOSING', angle: 135 },
    ]

    const statePositions = {}
    states.forEach(state => {
      const angleRad = (state.angle * Math.PI) / 180
      statePositions[state.id] = {
        x: centerX + radius * Math.cos(angleRad),
        y: centerY + radius * Math.sin(angleRad),
        name: state.name,
      }
    })

    const transitions = {}
    events.forEach(ev => {
      const key = `${ev.OldState}-${ev.NewState}`
      if (!transitions[key]) {
        transitions[key] = { from: ev.OldState, to: ev.NewState, count: 0 }
      }
      transitions[key].count++
    })

    const transitionList = Object.values(transitions).filter(t => t.from !== t.to)

    const maxCount = Math.max(...transitionList.map(t => t.count), 1)
    const maxActiveState = Math.max(
      ...events.map(e => e.NewState).map(s =>
        events.filter(e => e.NewState === s).length
      ),
      1
    )

    const g = svg.append('g')

    const defs = svg.append('defs')
    const marker = defs.append('marker')
      .attr('id', 'arrowhead')
      .attr('viewBox', '-0 -5 10 10')
      .attr('refX', 20)
      .attr('refY', 0)
      .attr('orient', 'auto')
      .attr('markerWidth', 6)
      .attr('markerHeight', 6)

    marker.append('path')
      .attr('d', 'M 0,-5 L 10,0 L 0,5')
      .attr('fill', '#38bdf8')

    transitionList.forEach(t => {
      const from = statePositions[t.from]
      const to = statePositions[t.to]
      if (!from || !to) return

      const midX = (from.x + to.x) / 2
      const midY = (from.y + to.y) / 2
      const dx = to.x - from.x
      const dy = to.y - from.y
      const dist = Math.sqrt(dx * dx + dy * dy)
      const offsetX = -dy / dist * 5
      const offsetY = dx / dist * 5

      const path = d3.path()
      path.moveTo(from.x + offsetX, from.y + offsetY)
      path.quadraticCurveTo(midX + offsetX, midY + offsetY, to.x + offsetX, to.y + offsetY)

      const strokeWidth = Math.max(1, Math.min(4, (t.count / maxCount) * 4))
      const opacity = Math.max(0.2, Math.min(1, (t.count / maxCount)))

      g.append('path')
        .attr('d', path.toString())
        .attr('fill', 'none')
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', strokeWidth)
        .attr('opacity', opacity)
        .attr('marker-end', 'url(#arrowhead)')

      if (t.count > 0) {
        g.append('text')
          .attr('x', midX + offsetX * 2)
          .attr('y', midY + offsetY * 2)
          .attr('text-anchor', 'middle')
          .attr('dominant-baseline', 'middle')
          .style('font-size', '10px')
          .style('fill', '#94a3b8')
          .text(t.count)
      }
    })

    const stateCounts = {}
    events.forEach(ev => {
      if (!stateCounts[ev.NewState]) {
        stateCounts[ev.NewState] = 0
      }
      stateCounts[ev.NewState]++
    })

    Object.entries(statePositions).forEach(([id, pos]) => {
      const count = stateCounts[id] || 0
      const size = Math.max(12, Math.min(28, 12 + (count / maxActiveState) * 16))

      g.append('circle')
        .attr('cx', pos.x)
        .attr('cy', pos.y)
        .attr('r', size)
        .attr('fill', count > 0 ? '#0ea5e9' : '#334155')
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', 2)
        .append('title')
        .text(`${pos.name}: ${count} 次转换`)

      g.append('text')
        .attr('x', pos.x)
        .attr('y', pos.y + size + 14)
        .attr('text-anchor', 'middle')
        .style('font-size', '10px')
        .style('fill', '#e2e8f0')
        .text(pos.name)
    })

  }, [events])

  return (
    <div ref={containerRef} style={{ width: '100%', height: '100%' }}>
      <svg ref={svgRef}></svg>
    </div>
  )
}

export default TcpStateDiagram
