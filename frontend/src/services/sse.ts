const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000'

type AlertHandler = (event: { type: string; data: unknown; ts: string }) => void

let eventSource: EventSource | null = null
const handlers: AlertHandler[] = []

export function connectSSE() {
  if (eventSource) return

  const token = localStorage.getItem('token') || ''
  eventSource = new EventSource(`${API_BASE}/events?token=${token}`)

  eventSource.onmessage = (e) => {
    if (e.data === ': heartbeat') return
    try {
      const parsed = JSON.parse(e.data)
      handlers.forEach((h) => h(parsed))
    } catch {
      // ignore malformed events
    }
  }

  eventSource.onerror = () => {
    eventSource?.close()
    eventSource = null
    // Reconnect after 5 seconds
    setTimeout(connectSSE, 5000)
  }
}

export function disconnectSSE() {
  eventSource?.close()
  eventSource = null
}

export function onAlert(handler: AlertHandler) {
  handlers.push(handler)
  return () => {
    const idx = handlers.indexOf(handler)
    if (idx > -1) handlers.splice(idx, 1)
  }
}
