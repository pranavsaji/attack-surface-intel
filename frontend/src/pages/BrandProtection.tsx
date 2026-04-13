import React, { useEffect, useState } from 'react'
import { getBrandAlerts } from '../services/api'
import { formatDistanceToNow } from 'date-fns'
import TakedownModal from '../components/TakedownModal'

export default function BrandProtection() {
  const [alerts, setAlerts] = useState<any[]>([])
  const [takedown, setTakedown] = useState<{ id: number; domain: string } | null>(null)

  const load = () => getBrandAlerts({ page_size: 100 }).then((r) => setAlerts(r.data.items))

  useEffect(() => { load() }, [])

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-gray-900">Brand & Fraud Protection</h1>

      <div className="grid grid-cols-3 gap-4">
        {['LOOKALIKE_DOMAIN', 'PHISHING_SITE', 'SOCIAL_IMPERSONATION'].map((type) => {
          const count = alerts.filter((a) => a.alert_type === type).length
          return (
            <div key={type} className="bg-white rounded-xl border p-4 shadow-sm">
              <div className="text-2xl font-bold text-brand-800">{count}</div>
              <div className="text-xs text-gray-500 mt-1">{type.replace(/_/g, ' ')}</div>
            </div>
          )
        })}
      </div>

      <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
            <tr>
              <th className="px-4 py-2 text-left">Type</th>
              <th className="px-4 py-2 text-left">Domain / URL</th>
              <th className="px-4 py-2 text-left">Severity</th>
              <th className="px-4 py-2 text-left">Registrar</th>
              <th className="px-4 py-2 text-left">Takedown</th>
              <th className="px-4 py-2 text-left">Detected</th>
              <th className="px-4 py-2 text-left">Action</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((a) => (
              <tr key={a.id} className="border-b hover:bg-gray-50">
                <td className="px-4 py-2 text-xs font-medium">{a.alert_type.replace(/_/g, ' ')}</td>
                <td className="px-4 py-2 font-mono text-xs text-red-600 max-w-[180px] truncate">{a.lookalike_domain}</td>
                <td className="px-4 py-2">
                  <span className={`text-xs px-1.5 py-0.5 rounded font-semibold ${a.severity === 'CRITICAL' ? 'bg-red-100 text-red-700' : 'bg-orange-100 text-orange-700'}`}>
                    {a.severity}
                  </span>
                </td>
                <td className="px-4 py-2 text-xs text-gray-400">{a.registrar || '—'}</td>
                <td className="px-4 py-2 text-xs">{a.takedown_status}</td>
                <td className="px-4 py-2 text-xs text-gray-400">
                  {a.created_at ? formatDistanceToNow(new Date(a.created_at), { addSuffix: true }) : '—'}
                </td>
                <td className="px-4 py-2">
                  {a.takedown_status === 'PENDING' && (
                    <button
                      onClick={() => setTakedown({ id: a.id, domain: a.lookalike_domain })}
                      className="text-xs bg-red-600 text-white px-2 py-1 rounded hover:bg-red-700"
                    >
                      Takedown
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {takedown && (
        <TakedownModal
          alertId={takedown.id}
          domain={takedown.domain}
          onClose={() => setTakedown(null)}
          onSuccess={() => { setTakedown(null); load() }}
        />
      )}
    </div>
  )
}
