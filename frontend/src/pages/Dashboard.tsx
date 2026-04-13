import React, { useEffect, useState } from 'react'
import { getAssetSummary, getRiskSummary, getScanStatus, triggerScan } from '../services/api'
import AlertFeed from '../components/AlertFeed'
import ShadowItProgress from '../components/ShadowItProgress'
import RiskTrendChart from '../components/RiskTrendChart'

export default function Dashboard() {
  const [assetSummary, setAssetSummary] = useState<any>(null)
  const [riskSummary, setRiskSummary] = useState<any>(null)
  const [scanning, setScanning] = useState(false)

  useEffect(() => {
    getAssetSummary().then((r) => setAssetSummary(r.data))
    getRiskSummary().then((r) => setRiskSummary(r.data))
  }, [])

  const handleScan = async () => {
    setScanning(true)
    try { await triggerScan('DELTA') } finally { setScanning(false) }
  }

  const tiers = assetSummary?.by_risk_tier || {}

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Security Dashboard</h1>
          <p className="text-sm text-gray-500 mt-0.5">Morgan State University — External Attack Surface Overview</p>
        </div>
        <button
          onClick={handleScan}
          disabled={scanning}
          className="bg-brand-800 text-white px-4 py-2 rounded-lg text-sm font-medium hover:bg-brand-700 disabled:opacity-50"
        >
          {scanning ? 'Scanning…' : '▶ Run Delta Scan'}
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: 'Critical Assets', value: tiers.CRITICAL ?? '—', color: 'text-red-600' },
          { label: 'High Risk Assets', value: tiers.HIGH ?? '—', color: 'text-orange-500' },
          { label: 'Total Assets', value: assetSummary?.total ?? '—', color: 'text-brand-800' },
          { label: 'Open KEV Vulns', value: riskSummary?.open_kev_vulns ?? '—', color: 'text-red-600' },
        ].map((kpi) => (
          <div key={kpi.label} className="bg-white rounded-xl border p-4 shadow-sm">
            <div className={`text-3xl font-bold ${kpi.color}`}>{kpi.value}</div>
            <div className="text-xs text-gray-500 mt-1">{kpi.label}</div>
          </div>
        ))}
      </div>

      {/* Shadow IT + Trend */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white rounded-xl border p-5 shadow-sm">
          <h2 className="text-sm font-semibold text-gray-700 mb-3">Shadow IT 90-Day Remediation</h2>
          <ShadowItProgress
            total={assetSummary?.shadow_it_total ?? 0}
            remediated={assetSummary?.shadow_it_remediated ?? 0}
            rate={assetSummary?.shadow_it_rate ?? 0}
          />
        </div>
        <div className="bg-white rounded-xl border p-5 shadow-sm">
          <h2 className="text-sm font-semibold text-gray-700 mb-3">Risk Trend</h2>
          <RiskTrendChart data={[]} />
        </div>
      </div>

      {/* Live Alert Feed */}
      <div className="bg-white rounded-xl border p-5 shadow-sm">
        <h2 className="text-sm font-semibold text-gray-700 mb-3">Live Alert Feed</h2>
        <AlertFeed />
      </div>
    </div>
  )
}
