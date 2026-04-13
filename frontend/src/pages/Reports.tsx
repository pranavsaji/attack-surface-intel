import React, { useEffect, useState } from 'react'
import { getReports, generateReport, getReportDownloadUrl } from '../services/api'
import { formatDistanceToNow } from 'date-fns'

const REPORT_TYPES = [
  { value: 'WEEKLY', label: 'Weekly Security Digest', days: 7 },
  { value: 'MONTHLY', label: 'Monthly Executive Brief', days: 30 },
  { value: 'SHADOW_IT', label: '90-Day Shadow IT Report', days: 90 },
  { value: 'ON_DEMAND', label: 'On-Demand (30 days)', days: 30 },
]

export default function Reports() {
  const [reports, setReports] = useState<any[]>([])
  const [generating, setGenerating] = useState(false)
  const [selectedType, setSelectedType] = useState('WEEKLY')

  const load = () => getReports().then((r) => setReports(r.data))

  useEffect(() => { load() }, [])

  const generate = async () => {
    setGenerating(true)
    try {
      const rt = REPORT_TYPES.find((t) => t.value === selectedType)!
      await generateReport(selectedType, rt.days)
      load()
    } finally {
      setGenerating(false)
    }
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-gray-900">Reports</h1>

      <div className="bg-white rounded-xl border p-5 shadow-sm flex flex-wrap gap-3 items-end">
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Report Type</label>
          <select
            value={selectedType}
            onChange={(e) => setSelectedType(e.target.value)}
            className="border rounded px-3 py-2 text-sm"
          >
            {REPORT_TYPES.map((t) => (
              <option key={t.value} value={t.value}>{t.label}</option>
            ))}
          </select>
        </div>
        <button
          onClick={generate}
          disabled={generating}
          className="bg-brand-800 text-white px-4 py-2 rounded-lg text-sm font-medium hover:bg-brand-700 disabled:opacity-50"
        >
          {generating ? 'Generating…' : 'Generate Report'}
        </button>
        {generating && (
          <p className="text-xs text-gray-400 self-center">AI is writing the report — this takes ~30 seconds…</p>
        )}
      </div>

      <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
            <tr>
              <th className="px-4 py-2 text-left">Title</th>
              <th className="px-4 py-2 text-left">Type</th>
              <th className="px-4 py-2 text-left">Period</th>
              <th className="px-4 py-2 text-left">Shadow IT Rate</th>
              <th className="px-4 py-2 text-left">Generated</th>
              <th className="px-4 py-2 text-left">Download</th>
            </tr>
          </thead>
          <tbody>
            {reports.length === 0 && (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-gray-400">No reports yet</td></tr>
            )}
            {reports.map((r) => (
              <tr key={r.id} className="border-b hover:bg-gray-50">
                <td className="px-4 py-2 font-medium text-xs max-w-[240px] truncate">{r.title}</td>
                <td className="px-4 py-2 text-xs text-gray-500">{r.report_type}</td>
                <td className="px-4 py-2 text-xs text-gray-400">
                  {r.period_start?.slice(0, 10)} – {r.period_end?.slice(0, 10)}
                </td>
                <td className="px-4 py-2 text-xs">
                  {r.shadow_it_remediation_rate !== null
                    ? <span className={r.shadow_it_remediation_rate >= 95 ? 'text-green-600 font-bold' : 'text-orange-600 font-bold'}>{r.shadow_it_remediation_rate}%</span>
                    : '—'}
                </td>
                <td className="px-4 py-2 text-xs text-gray-400">
                  {r.created_at ? formatDistanceToNow(new Date(r.created_at), { addSuffix: true }) : '—'}
                </td>
                <td className="px-4 py-2">
                  <a
                    href={getReportDownloadUrl(r.id)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs text-brand-700 hover:underline"
                  >
                    Download PDF
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
