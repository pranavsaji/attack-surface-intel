import React, { useEffect, useRef, useState } from 'react'

interface Message {
  role: 'user' | 'assistant'
  content: string
  timestamp: Date
}

const SUGGESTED = [
  'What are our most critical assets?',
  'Show me recent dark web alerts',
  'Which CVEs need immediate attention?',
  'What is our shadow IT remediation rate?',
  'Are there any active phishing threats?',
]

export default function Chat() {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      content:
        "Hello! I'm your AI security analyst. I have full context on Morgan State University's attack surface, dark web findings, brand alerts, and vulnerability intelligence. Ask me anything about your security posture.",
      timestamp: new Date(),
    },
  ])
  const [input, setInput] = useState('')
  const [streaming, setStreaming] = useState(false)
  const bottomRef = useRef<HTMLDivElement>(null)
  const abortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages])

  const send = async (text?: string) => {
    const content = (text ?? input).trim()
    if (!content || streaming) return
    setInput('')

    const userMsg: Message = { role: 'user', content, timestamp: new Date() }
    setMessages((m) => [...m, userMsg])
    setStreaming(true)

    const assistantMsg: Message = { role: 'assistant', content: '', timestamp: new Date() }
    setMessages((m) => [...m, assistantMsg])

    abortRef.current = new AbortController()

    try {
      const token = localStorage.getItem('token')
      const res = await fetch('/api/chat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ message: content }),
        signal: abortRef.current.signal,
      })

      if (!res.ok || !res.body) throw new Error('Chat request failed')

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n')
        buffer = lines.pop() ?? ''
        for (const line of lines) {
          if (line.startsWith('data: ')) {
            const chunk = line.slice(6)
            if (chunk === '[DONE]') continue
            setMessages((m) => {
              const updated = [...m]
              updated[updated.length - 1] = {
                ...updated[updated.length - 1],
                content: updated[updated.length - 1].content + chunk,
              }
              return updated
            })
          }
        }
      }
    } catch (err: any) {
      if (err.name !== 'AbortError') {
        setMessages((m) => {
          const updated = [...m]
          updated[updated.length - 1] = {
            ...updated[updated.length - 1],
            content: 'Sorry, I encountered an error. Please try again.',
          }
          return updated
        })
      }
    } finally {
      setStreaming(false)
    }
  }

  const stop = () => {
    abortRef.current?.abort()
    setStreaming(false)
  }

  return (
    <div className="flex flex-col h-full max-h-[calc(100vh-120px)]">
      <h1 className="text-2xl font-bold text-gray-900 mb-4 shrink-0">AI Security Analyst</h1>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto space-y-4 pb-4">
        {messages.map((msg, i) => (
          <div key={i} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
            <div
              className={`max-w-[75%] rounded-2xl px-4 py-3 text-sm ${
                msg.role === 'user'
                  ? 'bg-brand-800 text-white rounded-br-sm'
                  : 'bg-white border shadow-sm text-gray-800 rounded-bl-sm'
              }`}
            >
              {msg.role === 'assistant' && (
                <div className="text-xs font-semibold text-brand-700 mb-1">AI Analyst</div>
              )}
              <pre className="whitespace-pre-wrap font-sans leading-relaxed">{msg.content}</pre>
              {msg.role === 'assistant' && streaming && i === messages.length - 1 && (
                <span className="inline-block w-2 h-4 bg-brand-600 animate-pulse ml-1 align-middle" />
              )}
              <div className={`text-xs mt-1.5 ${msg.role === 'user' ? 'text-blue-200' : 'text-gray-400'}`}>
                {msg.timestamp.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
              </div>
            </div>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>

      {/* Suggested prompts (show when only greeting present) */}
      {messages.length === 1 && (
        <div className="shrink-0 flex flex-wrap gap-2 mb-3">
          {SUGGESTED.map((s) => (
            <button
              key={s}
              onClick={() => send(s)}
              className="text-xs border rounded-full px-3 py-1.5 text-brand-700 hover:bg-brand-50 hover:border-brand-400 transition"
            >
              {s}
            </button>
          ))}
        </div>
      )}

      {/* Input */}
      <div className="shrink-0 flex gap-2 bg-white border rounded-xl shadow-sm p-2">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } }}
          placeholder="Ask about your attack surface, vulnerabilities, dark web findings…"
          className="flex-1 text-sm px-2 py-1.5 outline-none resize-none"
          disabled={streaming}
        />
        {streaming ? (
          <button
            onClick={stop}
            className="bg-red-600 text-white text-sm px-4 py-2 rounded-lg hover:bg-red-700 shrink-0"
          >
            Stop
          </button>
        ) : (
          <button
            onClick={() => send()}
            disabled={!input.trim()}
            className="bg-brand-800 text-white text-sm px-4 py-2 rounded-lg hover:bg-brand-700 disabled:opacity-40 shrink-0"
          >
            Send
          </button>
        )}
      </div>
    </div>
  )
}
