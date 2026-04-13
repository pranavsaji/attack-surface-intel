import React, { useEffect, useState } from 'react'
import { getAssets, patchAsset } from '../services/api'
import RiskScoreBadge from '../components/RiskScoreBadge'

const ASSET_TYPES = ['', 'IP', 'DOMAIN', 'SUBDOMAIN', 'CLOUD_INSTANCE', 'API_ENDPOINT']
const RISK_TIERS = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

export default function AssetInventory() {
  const [assets, setAssets] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [filters, setFilters] = useState({ asset_type: '', risk_tier: '', is_shadow_it: '', search: '' })
  const [loading, setLoading] = useState(false)

  const fetchAssets = async () => {
    setLoading(true)
    try {
      const params: any = { page, page_size: 50 }
      if (filters.asset_type) params.asset_type = filters.asset_type
      if (filters.risk_tier) params.risk_tier = filters.risk_tier
      if (filters.is_shadow_it) params.is_shadow_it = filters.is_shadow_it === 'true'
      if (filters.search) params.search = filters.search
      const res = await getAssets(params)
      setAssets(res.data.items)
      setTotal(res.data.total)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchAssets() }, [page, filters])

  const authorize = async (id: number) => {
    await patchAsset(id, { cmdb_status: 'AUTHORIZED', is_authorized: true })
    fetchAssets()
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-gray-900">Asset Inventory</h1>

      {/* Filters */}
      <div className="bg-white rounded-xl border p-4 flex flex-wrap gap-3">
        <input
          placeholder="Search assets…"
          value={filters.search}
          onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
          className="border rounded px-3 py-1.5 text-sm flex-1 min-w-[180px]"
        />
        <select value={filters.asset_type} onChange={(e) => setFilters((f) => ({ ...f, asset_type: e.target.value }))} className="border rounded px-3 py-1.5 text-sm">
          {ASSET_TYPES.map((t) => <option key={t} value={t}>{t || 'All Types'}</option>)}
        </select>
        <select value={filters.risk_tier} onChange={(e) => setFilters((f) => ({ ...f, risk_tier: e.target.value }))} className="border rounded px-3 py-1.5 text-sm">
          {RISK_TIERS.map((t) => <option key={t} value={t}>{t || 'All Tiers'}</option>)}
        </select>
        <select value={filters.is_shadow_it} onChange={(e) => setFilters((f) => ({ ...f, is_shadow_it: e.target.value }))} className="border rounded px-3 py-1.5 text-sm">
          <option value="">All Assets</option>
          <option value="true">Shadow IT Only</option>
          <option value="false">Authorized Only</option>
        </select>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
        <div className="px-4 py-2 border-b text-xs text-gray-500">{total} assets found</div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
              <tr>
                <th className="px-4 py-2 text-left">Asset</th>
                <th className="px-4 py-2 text-left">Type</th>
                <th className="px-4 py-2 text-left">Risk</th>
                <th className="px-4 py-2 text-left">Source</th>
                <th className="px-4 py-2 text-left">CMDB</th>
                <th className="px-4 py-2 text-left">Owner</th>
                <th className="px-4 py-2 text-left">Action</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={7} className="px-4 py-8 text-center text-gray-400">Loading…</td></tr>
              ) : assets.map((a) => (
                <tr key={a.id} className="border-b hover:bg-gray-50">
                  <td className="px-4 py-2 font-mono text-xs max-w-[200px] truncate">{a.value}</td>
                  <td className="px-4 py-2 text-gray-500 text-xs">{a.asset_type}</td>
                  <td className="px-4 py-2"><RiskScoreBadge score={a.risk_score} tier={a.risk_tier} /></td>
                  <td className="px-4 py-2 text-xs text-gray-400">{a.discovery_source}</td>
                  <td className="px-4 py-2">
                    <span className={`text-xs px-1.5 py-0.5 rounded ${a.is_shadow_it ? 'bg-red-100 text-red-700' : 'bg-green-100 text-green-700'}`}>
                      {a.cmdb_status}
                    </span>
                  </td>
                  <td className="px-4 py-2 text-xs text-gray-500">{a.owner_dept || '—'}</td>
                  <td className="px-4 py-2">
                    {a.is_shadow_it && !a.is_authorized && (
                      <button onClick={() => authorize(a.id)} className="text-xs text-brand-700 hover:underline">Authorize</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {/* Pagination */}
        <div className="flex justify-between px-4 py-2 border-t text-xs text-gray-500">
          <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1} className="disabled:opacity-30">← Prev</button>
          <span>Page {page}</span>
          <button onClick={() => setPage((p) => p + 1)} disabled={assets.length < 50} className="disabled:opacity-30">Next →</button>
        </div>
      </div>
    </div>
  )
}
