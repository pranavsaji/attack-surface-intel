import React, { useEffect, useRef } from 'react'
import * as d3 from 'd3'

interface Asset {
  id: number
  value: string
  asset_type: string
  risk_tier: string
  is_shadow_it: boolean
}

interface Props {
  assets: Asset[]
}

const TIER_COLOR: Record<string, string> = {
  CRITICAL: '#dc2626',
  HIGH: '#ea580c',
  MEDIUM: '#ca8a04',
  LOW: '#16a34a',
}

const TYPE_RADIUS: Record<string, number> = {
  DOMAIN: 14,
  SUBDOMAIN: 10,
  IP: 10,
  CLOUD_INSTANCE: 12,
  API_ENDPOINT: 8,
}

export default function AttackSurfaceGraph({ assets }: Props) {
  const svgRef = useRef<SVGSVGElement>(null)

  useEffect(() => {
    if (!svgRef.current || assets.length === 0) return

    const width = svgRef.current.clientWidth || 800
    const height = 420

    d3.select(svgRef.current).selectAll('*').remove()

    const svg = d3
      .select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    const g = svg.append('g')

    // Zoom/pan
    svg.call(
      d3.zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.3, 3])
        .on('zoom', (event) => g.attr('transform', event.transform))
    )

    // Build nodes + links (connect subdomains/IPs to their parent domain)
    const nodes: any[] = assets.slice(0, 120).map((a) => ({
      ...a,
      id: String(a.id),
    }))

    const domainMap: Record<string, string> = {}
    nodes.forEach((n) => {
      if (n.asset_type === 'DOMAIN') domainMap[n.value] = n.id
    })

    const links: any[] = []
    nodes.forEach((n) => {
      if (n.asset_type === 'SUBDOMAIN' || n.asset_type === 'IP' || n.asset_type === 'API_ENDPOINT') {
        const parts = n.value.split('.')
        for (let i = 1; i < parts.length - 1; i++) {
          const parent = parts.slice(i).join('.')
          if (domainMap[parent]) {
            links.push({ source: domainMap[parent], target: n.id })
            break
          }
        }
      }
    })

    const simulation = d3
      .forceSimulation(nodes)
      .force('link', d3.forceLink(links).id((d: any) => d.id).distance(60))
      .force('charge', d3.forceManyBody().strength(-120))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius((d: any) => (TYPE_RADIUS[d.asset_type] || 8) + 4))

    g.append('g')
      .attr('stroke', '#e2e8f0')
      .attr('stroke-width', 1)
      .selectAll('line')
      .data(links)
      .join('line')

    const node = g
      .append('g')
      .selectAll('g')
      .data(nodes)
      .join('g')
      .call(
        d3.drag<SVGGElement, any>()
          .on('start', (event, d) => {
            if (!event.active) simulation.alphaTarget(0.3).restart()
            d.fx = d.x; d.fy = d.y
          })
          .on('drag', (event, d) => { d.fx = event.x; d.fy = event.y })
          .on('end', (event, d) => {
            if (!event.active) simulation.alphaTarget(0)
            d.fx = null; d.fy = null
          })
      )

    node.append('circle')
      .attr('r', (d: any) => TYPE_RADIUS[d.asset_type] || 8)
      .attr('fill', (d: any) => TIER_COLOR[d.risk_tier] || '#94a3b8')
      .attr('fill-opacity', 0.85)
      .attr('stroke', (d: any) => d.is_shadow_it ? '#f97316' : '#fff')
      .attr('stroke-width', (d: any) => d.is_shadow_it ? 2.5 : 1.5)

    node.append('title').text((d: any) => `${d.value}\n${d.asset_type} · ${d.risk_tier}${d.is_shadow_it ? ' · Shadow IT' : ''}`)

    node.append('text')
      .attr('dy', (d: any) => -(TYPE_RADIUS[d.asset_type] || 8) - 3)
      .attr('text-anchor', 'middle')
      .attr('font-size', 9)
      .attr('fill', '#475569')
      .text((d: any) => d.value.length > 20 ? d.value.slice(0, 18) + '…' : d.value)

    simulation.on('tick', () => {
      g.selectAll('line')
        .attr('x1', (d: any) => d.source.x)
        .attr('y1', (d: any) => d.source.y)
        .attr('x2', (d: any) => d.target.x)
        .attr('y2', (d: any) => d.target.y)

      node.attr('transform', (d: any) => `translate(${d.x},${d.y})`)
    })

    return () => { simulation.stop() }
  }, [assets])

  if (assets.length === 0) {
    return <div className="flex items-center justify-center h-48 text-gray-400 text-sm">No assets to display</div>
  }

  return (
    <div className="relative">
      <svg ref={svgRef} className="w-full rounded-lg bg-slate-50" style={{ height: 420 }} />
      <div className="absolute bottom-3 left-3 flex flex-wrap gap-2">
        {Object.entries(TIER_COLOR).map(([tier, color]) => (
          <span key={tier} className="flex items-center gap-1 text-xs text-gray-600 bg-white/80 px-2 py-0.5 rounded-full border">
            <span style={{ backgroundColor: color }} className="inline-block w-2.5 h-2.5 rounded-full" />
            {tier}
          </span>
        ))}
        <span className="flex items-center gap-1 text-xs text-gray-600 bg-white/80 px-2 py-0.5 rounded-full border">
          <span className="inline-block w-2.5 h-2.5 rounded-full border-2 border-orange-400" />
          Shadow IT
        </span>
      </div>
    </div>
  )
}
