import React, { useState } from 'react'
import { initiateTakedown } from '../services/api'

interface Props {
  alertId: number
  domain: string
  onClose: () => void
  onSuccess: () => void
}

export default function TakedownModal({ alertId, domain, onClose, onSuccess }: Props) {
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<string | null>(null)

  const handleSubmit = async () => {
    setLoading(true)
    try {
      const res = await initiateTakedown(alertId)
      setResult(res.data?.report || 'Takedown request submitted successfully.')
      onSuccess()
    } catch (e) {
      setResult('Failed to initiate takedown. Please try manually.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50">
      <div className="bg-white rounded-xl shadow-2xl w-full max-w-lg p-6">
        <h2 className="text-lg font-bold text-gray-900 mb-1">Initiate Takedown</h2>
        <p className="text-sm text-gray-500 mb-4">
          This will generate and submit an abuse report for <span className="font-mono text-red-600">{domain}</span> to the registrar.
        </p>
        {result ? (
          <pre className="text-xs bg-gray-50 border rounded p-3 max-h-60 overflow-y-auto whitespace-pre-wrap">{result}</pre>
        ) : (
          <p className="text-sm text-gray-600">
            An automated abuse report will be sent to the registrar's abuse contact. Evidence is collected from RDAP, DNS, and VirusTotal data.
          </p>
        )}
        <div className="flex justify-end gap-2 mt-5">
          <button onClick={onClose} className="px-4 py-2 text-sm rounded border text-gray-600 hover:bg-gray-50">
            Cancel
          </button>
          {!result && (
            <button
              onClick={handleSubmit}
              disabled={loading}
              className="px-4 py-2 text-sm rounded bg-red-600 text-white hover:bg-red-700 disabled:opacity-50"
            >
              {loading ? 'Submitting…' : 'Submit Takedown Request'}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
