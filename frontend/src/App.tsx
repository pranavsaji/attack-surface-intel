import React, { useEffect, useState } from 'react'
import { BrowserRouter, Routes, Route, NavLink, Navigate, useNavigate } from 'react-router-dom'

import Dashboard from './pages/Dashboard'
import AssetInventory from './pages/AssetInventory'
import DarkWebAlerts from './pages/DarkWebAlerts'
import BrandProtection from './pages/BrandProtection'
import Vulnerabilities from './pages/Vulnerabilities'
import Reports from './pages/Reports'
import Chat from './pages/Chat'
import Settings from './pages/Settings'
import Login from './pages/Login'

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: '◉' },
  { to: '/assets', label: 'Asset Inventory', icon: '⬡' },
  { to: '/darkweb', label: 'Dark Web', icon: '◈' },
  { to: '/brand', label: 'Brand Protection', icon: '◆' },
  { to: '/vulns', label: 'Vulnerabilities', icon: '⚠' },
  { to: '/reports', label: 'Reports', icon: '▤' },
  { to: '/chat', label: 'AI Analyst', icon: '◎' },
  { to: '/settings', label: 'Settings', icon: '⚙' },
]

function RequireAuth({ children }: { children: React.ReactNode }) {
  const token = localStorage.getItem('token')
  if (!token) return <Navigate to="/login" replace />
  return <>{children}</>
}

function AppLayout() {
  const navigate = useNavigate()
  const [userEmail, setUserEmail] = useState('')

  useEffect(() => {
    try {
      const token = localStorage.getItem('token')
      if (!token) return
      const payload = JSON.parse(atob(token.split('.')[1]))
      setUserEmail(payload.sub || '')
    } catch {}
  }, [])

  const logout = () => {
    localStorage.removeItem('token')
    navigate('/login')
  }

  return (
    <div className="flex h-screen bg-gray-100 overflow-hidden">
      {/* Sidebar */}
      <aside className="w-56 bg-brand-900 text-white flex flex-col shrink-0">
        <div className="px-5 py-5 border-b border-brand-700">
          <div className="text-xs font-semibold text-blue-300 uppercase tracking-wider mb-0.5">Morgan State</div>
          <div className="text-sm font-bold leading-tight">EASM & CTI Platform</div>
        </div>

        <nav className="flex-1 py-3 overflow-y-auto">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `flex items-center gap-3 px-5 py-2.5 text-sm transition-colors ${
                  isActive
                    ? 'bg-brand-700 text-white font-medium'
                    : 'text-blue-200 hover:bg-brand-800 hover:text-white'
                }`
              }
            >
              <span className="text-base leading-none">{item.icon}</span>
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="px-5 py-4 border-t border-brand-700">
          <div className="text-xs text-blue-300 truncate mb-2">{userEmail}</div>
          <button
            onClick={logout}
            className="text-xs text-blue-300 hover:text-white transition"
          >
            Sign out
          </button>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto p-6">
        <Routes>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/assets" element={<AssetInventory />} />
          <Route path="/darkweb" element={<DarkWebAlerts />} />
          <Route path="/brand" element={<BrandProtection />} />
          <Route path="/vulns" element={<Vulnerabilities />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/chat" element={<Chat />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </main>
    </div>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          path="/*"
          element={
            <RequireAuth>
              <AppLayout />
            </RequireAuth>
          }
        />
      </Routes>
    </BrowserRouter>
  )
}
