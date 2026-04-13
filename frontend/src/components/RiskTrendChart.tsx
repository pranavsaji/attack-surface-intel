import React from 'react'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts'

interface DataPoint {
  date: string
  critical: number
  high: number
  medium: number
}

interface Props {
  data: DataPoint[]
}

export default function RiskTrendChart({ data }: Props) {
  if (!data || data.length === 0) {
    return <div className="text-sm text-gray-400 py-8 text-center">No trend data available</div>
  }
  return (
    <ResponsiveContainer width="100%" height={220}>
      <LineChart data={data} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
        <XAxis dataKey="date" tick={{ fontSize: 11 }} />
        <YAxis tick={{ fontSize: 11 }} />
        <Tooltip />
        <Legend iconSize={10} />
        <Line type="monotone" dataKey="critical" stroke="#dc2626" strokeWidth={2} dot={false} />
        <Line type="monotone" dataKey="high"     stroke="#ea580c" strokeWidth={2} dot={false} />
        <Line type="monotone" dataKey="medium"   stroke="#ca8a04" strokeWidth={1} dot={false} />
      </LineChart>
    </ResponsiveContainer>
  )
}
