import React, { useEffect, useState } from 'react'
import { getVulns, getVuln, createTicket, updateVulnStatus } from '../services/api'

export default function Vulnerabilities() {
  const [vulns, setVulns] = useState<any[]>([])
  const [selected, setSelected] = useState<any>(null)
  const [filters, setFilters] = useState({ in_kev: '', severity: '', status: '' })
  const [loading, setLoading] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const params: any = { page_size: 100, min_cvss: 0 }
      if (filters.in_kev) params.in_kev = filters.in_kev === 'true'
      if (filters.severity) params.severity = filters.severity
      if (filters.status) params.status = filters.status
      const res = await getVulns(params)
      setVulns(res.data.items)
    } finally { setLoading(false) }
  }

  const openDetail = async (id: number) => {
    const res = await getVuln(id)
    setSelected(res.data)
  }

  useEffect(() => { load() }, [filters])

  const handleTicket = async (id: number) => {
    await createTicket(id)
    openDetail(id)
  }

  return (
    <div className="flex gap-4 h-full">
      {/* List */}
      <div className="flex-1 space-y-3 min-w-0">
        <h1 className="text-2xl font-bold text-gray-900">Vulnerabilities</h1>
        <div className="flex gap-2 flex-wrap">
          <select value={filters.severity} onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))} className="border rounded px-2 py-1 text-sm">
            <option value="">All Severities</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select value={filters.in_kev} onChange={(e) => setFilters((f) => ({ ...f, in_kev: e.target.value }))} className="border rounded px-2 py-1 text-sm">
            <option value="">All CVEs</option>
            <option value="true">KEV Only</option>
          </select>
          <select value={filters.status} onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))} className="border rounded px-2 py-1 text-sm">
            <option value="">All Statuses</option>
            {['OPEN', 'IN_PROGRESS', 'REMEDIATED'].map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>
        <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
              <tr>
                <th className="px-4 py-2 text-left">CVE ID</th>
                <th className="px-4 py-2 text-left">CVSS</th>
                <th className="px-4 py-2 text-left">KEV</th>
                <th className="px-4 py-2 text-left">Exploit</th>
                <th className="px-4 py-2 text-left">Status</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={5} className="px-4 py-8 text-center text-gray-400">Loading…</td></tr>
              ) : vulns.map((v) => (
                <tr
                  key={v.id}
                  onClick={() => openDetail(v.id)}
                  className={`border-b cursor-pointer hover:bg-blue-50 ${selected?.id === v.id ? 'bg-blue-50' : ''}`}
                >
                  <td className="px-4 py-2 font-mono text-xs text-brand-700">{v.cve_id}</td>
                  <td className="px-4 py-2">
                    <span className={`font-bold ${v.cvss_score >= 9 ? 'text-red-600' : v.cvss_score >= 7 ? 'text-orange-500' : 'text-yellow-600'}`}>
                      {v.cvss_score?.toFixed(1)}
                    </span>
                  </td>
                  <td className="px-4 py-2">{v.in_cisa_kev ? <span className="text-xs bg-red-100 text-red-700 px-1.5 py-0.5 rounded font-semibold">KEV</span> : '—'}</td>
                  <td className="px-4 py-2">{v.exploit_available ? '⚠️' : '—'}</td>
                  <td className="px-4 py-2 text-xs text-gray-500">{v.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detail Panel */}
      {selected && (
        <div className="w-96 bg-white rounded-xl border shadow-sm p-5 space-y-3 overflow-y-auto shrink-0">
          <div className="flex justify-between items-start">
            <h2 className="font-mono font-bold text-brand-800">{selected.cve_id}</h2>
            <button onClick={() => setSelected(null)} className="text-gray-400 hover:text-gray-600">✕</button>
          </div>
          <div className="text-xs text-gray-500 space-y-1">
            <div><span className="font-medium">CVSS:</span> {selected.cvss_score}</div>
            <div><span className="font-medium">Vector:</span> {selected.cvss_vector || '—'}</div>
            <div><span className="font-medium">KEV:</span> {selected.in_cisa_kev ? 'Yes' : 'No'}</div>
            <div><span className="font-medium">Exploit:</span> {selected.exploit_available ? 'Available' : 'None'}</div>
            <div><span className="font-medium">Ticket:</span> {selected.servicenow_ticket_id || '—'}</div>
          </div>
          <p className="text-xs text-gray-600">{selected.description}</p>
          {selected.ai_remediation && (
            <div>
              <div className="text-xs font-semibold text-gray-700 mb-1">AI Remediation</div>
              <pre className="text-xs bg-gray-50 border rounded p-2 whitespace-pre-wrap max-h-60 overflow-y-auto">{selected.ai_remediation}</pre>
            </div>
          )}
          <div className="flex gap-2">
            {!selected.servicenow_ticket_id && (
              <button onClick={() => handleTicket(selected.id)} className="text-xs bg-brand-800 text-white px-3 py-1.5 rounded hover:bg-brand-700">Create Ticket</button>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
