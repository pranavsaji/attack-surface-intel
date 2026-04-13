import React, { useEffect, useState } from 'react'
import { getDarkwebAlerts, getCredentialExposures, acknowledgeAlert } from '../services/api'
import { formatDistanceToNow } from 'date-fns'
import CredentialExposureTable from '../components/CredentialExposureTable'

const SEV_COLORS: Record<string, string> = {
  CRITICAL: 'bg-red-100 text-red-800',
  HIGH: 'bg-orange-100 text-orange-800',
  MEDIUM: 'bg-yellow-100 text-yellow-800',
  LOW: 'bg-green-100 text-green-700',
}

export default function DarkWebAlerts() {
  const [alerts, setAlerts] = useState<any[]>([])
  const [creds, setCreds] = useState<any[]>([])
  const [tab, setTab] = useState<'alerts' | 'credentials'>('alerts')

  const load = () => {
    getDarkwebAlerts({ page_size: 100 }).then((r) => setAlerts(r.data.items))
    getCredentialExposures({ page_size: 100 }).then((r) => setCreds(r.data.items))
  }

  useEffect(() => { load() }, [])

  const ack = async (id: number) => {
    await acknowledgeAlert(id)
    load()
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-gray-900">Dark Web Surveillance</h1>

      <div className="flex gap-2 border-b">
        {(['alerts', 'credentials'] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`pb-2 px-4 text-sm font-medium border-b-2 transition ${tab === t ? 'border-brand-700 text-brand-700' : 'border-transparent text-gray-500'}`}
          >
            {t === 'alerts' ? `Alerts (${alerts.length})` : `Credentials (${creds.length})`}
          </button>
        ))}
      </div>

      {tab === 'alerts' && (
        <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
              <tr>
                <th className="px-4 py-2 text-left">Category</th>
                <th className="px-4 py-2 text-left">Source</th>
                <th className="px-4 py-2 text-left">Severity</th>
                <th className="px-4 py-2 text-left">Details</th>
                <th className="px-4 py-2 text-left">Time</th>
                <th className="px-4 py-2 text-left">Action</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id} className={`border-b hover:bg-gray-50 ${a.acknowledged ? 'opacity-50' : ''}`}>
                  <td className="px-4 py-2 font-medium text-xs">{a.category.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-2 text-xs text-gray-500 max-w-[140px] truncate">{a.source}</td>
                  <td className="px-4 py-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${SEV_COLORS[a.severity] || ''}`}>{a.severity}</span>
                  </td>
                  <td className="px-4 py-2 text-xs text-gray-600 max-w-[200px] truncate">{a.context_snippet || a.matched_value}</td>
                  <td className="px-4 py-2 text-xs text-gray-400">
                    {a.created_at ? formatDistanceToNow(new Date(a.created_at), { addSuffix: true }) : '—'}
                  </td>
                  <td className="px-4 py-2">
                    {!a.acknowledged && (
                      <button onClick={() => ack(a.id)} className="text-xs text-brand-700 hover:underline">Ack</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'credentials' && (
        <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
          <CredentialExposureTable credentials={creds} onReset={load} />
        </div>
      )}
    </div>
  )
}
