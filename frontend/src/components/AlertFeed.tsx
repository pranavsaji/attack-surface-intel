import React, { useEffect, useState } from 'react'
import { onAlert, connectSSE } from '../services/sse'
import { formatDistanceToNow } from 'date-fns'
import clsx from 'clsx'

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: 'border-l-red-500 bg-red-50',
  HIGH:     'border-l-orange-400 bg-orange-50',
  MEDIUM:   'border-l-yellow-400 bg-yellow-50',
  LOW:      'border-l-green-400 bg-green-50',
}

interface Alert {
  id: string
  type: string
  severity: string
  ts: string
  data: Record<string, unknown>
}

export default function AlertFeed({ maxItems = 20 }: { maxItems?: number }) {
  const [alerts, setAlerts] = useState<Alert[]>([])

  useEffect(() => {
    connectSSE()
    const unsub = onAlert((event) => {
      if (event.type === 'connected') return
      setAlerts((prev) => [
        { id: `${event.ts}-${Math.random()}`, type: event.type, severity: (event.data as any)?.severity || 'MEDIUM', ts: event.ts, data: event.data as any },
        ...prev.slice(0, maxItems - 1),
      ])
    })
    return unsub
  }, [maxItems])

  if (alerts.length === 0) {
    return (
      <div className="text-sm text-gray-400 py-8 text-center">
        No alerts yet — live feed connected
      </div>
    )
  }

  return (
    <div className="space-y-2 max-h-96 overflow-y-auto">
      {alerts.map((a) => (
        <div key={a.id} className={clsx('border-l-4 px-3 py-2 rounded-r text-sm', SEVERITY_STYLES[a.severity] || SEVERITY_STYLES.LOW)}>
          <div className="flex justify-between items-start">
            <span className="font-semibold text-gray-800">{a.type.replace(/_/g, ' ')}</span>
            <span className="text-xs text-gray-400 ml-2 shrink-0">
              {formatDistanceToNow(new Date(a.ts), { addSuffix: true })}
            </span>
          </div>
          {(a.data as any)?.context && (
            <p className="text-gray-600 text-xs mt-0.5 line-clamp-2">{(a.data as any).context}</p>
          )}
        </div>
      ))}
    </div>
  )
}
