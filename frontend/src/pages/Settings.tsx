import React, { useEffect, useState } from 'react'
import {
  getWatchlist, addKeyword, deleteKeyword,
  getAlertConfig, updateAlertConfig,
  getUsers, createUser, deleteUser,
} from '../services/api'

export default function Settings() {
  const [tab, setTab] = useState<'watchlist' | 'alerts' | 'users'>('watchlist')

  // Watchlist
  const [keywords, setKeywords] = useState<any[]>([])
  const [newKeyword, setNewKeyword] = useState('')
  const [newCategory, setNewCategory] = useState('GENERAL')

  // Alert config
  const [alertConfig, setAlertConfig] = useState<any>(null)
  const [configDirty, setConfigDirty] = useState(false)

  // Users (CISO only)
  const [users, setUsers] = useState<any[]>([])
  const [newUser, setNewUser] = useState({ email: '', password: '', role: 'analyst' })
  const [userError, setUserError] = useState('')

  const role = (() => {
    try {
      const token = localStorage.getItem('token')
      if (!token) return ''
      const payload = JSON.parse(atob(token.split('.')[1]))
      return payload.role || ''
    } catch { return '' }
  })()

  const loadWatchlist = () => getWatchlist().then((r) => setKeywords(r.data))
  const loadAlertConfig = () => getAlertConfig().then((r) => setAlertConfig(r.data))
  const loadUsers = () => getUsers().then((r) => setUsers(r.data)).catch(() => {})

  useEffect(() => {
    loadWatchlist()
    loadAlertConfig()
    if (role === 'ciso') loadUsers()
  }, [])

  const addKeyword = async () => {
    if (!newKeyword.trim()) return
    await addKeyword({ keyword: newKeyword.trim(), category: newCategory })
    setNewKeyword('')
    loadWatchlist()
  }

  const removeKeyword = async (id: number) => {
    await deleteKeyword(id)
    loadWatchlist()
  }

  const saveAlertConfig = async () => {
    await updateAlertConfig(alertConfig)
    setConfigDirty(false)
  }

  const addUser = async () => {
    setUserError('')
    try {
      await createUser(newUser)
      setNewUser({ email: '', password: '', role: 'analyst' })
      loadUsers()
    } catch (e: any) {
      setUserError(e.response?.data?.detail || 'Failed to create user')
    }
  }

  const removeUser = async (id: number) => {
    await deleteUser(id)
    loadUsers()
  }

  const TABS = [
    { key: 'watchlist', label: 'Watchlist Keywords' },
    { key: 'alerts', label: 'Alert Thresholds' },
    ...(role === 'ciso' ? [{ key: 'users', label: 'User Management' }] : []),
  ] as const

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-gray-900">Settings</h1>

      <div className="flex gap-2 border-b">
        {TABS.map((t) => (
          <button
            key={t.key}
            onClick={() => setTab(t.key as any)}
            className={`pb-2 px-4 text-sm font-medium border-b-2 transition ${
              tab === t.key ? 'border-brand-700 text-brand-700' : 'border-transparent text-gray-500'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Watchlist */}
      {tab === 'watchlist' && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border p-4 shadow-sm flex flex-wrap gap-2 items-end">
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Keyword</label>
              <input
                value={newKeyword}
                onChange={(e) => setNewKeyword(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && addKeyword()}
                placeholder="e.g. morgan.edu password"
                className="border rounded px-3 py-1.5 text-sm w-64"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Category</label>
              <select
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value)}
                className="border rounded px-3 py-1.5 text-sm"
              >
                {['GENERAL', 'CREDENTIAL', 'BRAND', 'RANSOMWARE', 'EXECUTIVE'].map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </div>
            <button
              onClick={addKeyword}
              className="bg-brand-800 text-white px-4 py-1.5 rounded-lg text-sm hover:bg-brand-700"
            >
              Add Keyword
            </button>
          </div>

          <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
                <tr>
                  <th className="px-4 py-2 text-left">Keyword</th>
                  <th className="px-4 py-2 text-left">Category</th>
                  <th className="px-4 py-2 text-left">Active</th>
                  <th className="px-4 py-2 text-left">Action</th>
                </tr>
              </thead>
              <tbody>
                {keywords.length === 0 && (
                  <tr><td colSpan={4} className="px-4 py-8 text-center text-gray-400">No keywords configured</td></tr>
                )}
                {keywords.map((k) => (
                  <tr key={k.id} className="border-b hover:bg-gray-50">
                    <td className="px-4 py-2 font-mono text-xs">{k.keyword}</td>
                    <td className="px-4 py-2 text-xs text-gray-500">{k.category}</td>
                    <td className="px-4 py-2">
                      <span className={`text-xs px-1.5 py-0.5 rounded ${k.is_active ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-500'}`}>
                        {k.is_active ? 'Active' : 'Inactive'}
                      </span>
                    </td>
                    <td className="px-4 py-2">
                      <button
                        onClick={() => removeKeyword(k.id)}
                        className="text-xs text-red-500 hover:underline"
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Alert Config */}
      {tab === 'alerts' && alertConfig && (
        <div className="bg-white rounded-xl border p-6 shadow-sm space-y-6 max-w-xl">
          <div className="space-y-4">
            <h2 className="text-sm font-semibold text-gray-700">Severity Thresholds</h2>

            <label className="block">
              <span className="text-xs text-gray-600">Critical CVSS Threshold (current: {alertConfig.critical_cvss_threshold})</span>
              <input
                type="range" min={7} max={10} step={0.1}
                value={alertConfig.critical_cvss_threshold}
                onChange={(e) => { setAlertConfig({ ...alertConfig, critical_cvss_threshold: parseFloat(e.target.value) }); setConfigDirty(true) }}
                className="w-full mt-1"
              />
              <div className="flex justify-between text-xs text-gray-400"><span>7.0</span><span>10.0</span></div>
            </label>

            <label className="block">
              <span className="text-xs text-gray-600">Certificate Expiry Warning (days): {alertConfig.cert_expiry_warning_days}</span>
              <input
                type="range" min={7} max={60} step={1}
                value={alertConfig.cert_expiry_warning_days}
                onChange={(e) => { setAlertConfig({ ...alertConfig, cert_expiry_warning_days: parseInt(e.target.value) }); setConfigDirty(true) }}
                className="w-full mt-1"
              />
              <div className="flex justify-between text-xs text-gray-400"><span>7d</span><span>60d</span></div>
            </label>
          </div>

          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-gray-700">Notification Channels</h2>
            {[
              { key: 'email_enabled', label: 'Email Notifications' },
              { key: 'siem_enabled', label: 'SIEM Export (Splunk/Sentinel)' },
              { key: 'slack_enabled', label: 'Slack Notifications' },
            ].map(({ key, label }) => (
              <label key={key} className="flex items-center gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={alertConfig[key] ?? false}
                  onChange={(e) => { setAlertConfig({ ...alertConfig, [key]: e.target.checked }); setConfigDirty(true) }}
                  className="w-4 h-4 accent-brand-800"
                />
                <span className="text-sm text-gray-700">{label}</span>
              </label>
            ))}
          </div>

          <div>
            <label className="block text-xs text-gray-600 mb-1">Alert Email Recipients (comma-separated)</label>
            <textarea
              rows={2}
              value={alertConfig.alert_recipients || ''}
              onChange={(e) => { setAlertConfig({ ...alertConfig, alert_recipients: e.target.value }); setConfigDirty(true) }}
              className="w-full border rounded px-3 py-2 text-sm"
            />
          </div>

          <button
            onClick={saveAlertConfig}
            disabled={!configDirty}
            className="bg-brand-800 text-white px-5 py-2 rounded-lg text-sm hover:bg-brand-700 disabled:opacity-40"
          >
            Save Changes
          </button>
        </div>
      )}

      {/* Users (CISO only) */}
      {tab === 'users' && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border p-4 shadow-sm flex flex-wrap gap-2 items-end">
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Email</label>
              <input
                value={newUser.email}
                onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
                placeholder="user@morgan.edu"
                className="border rounded px-3 py-1.5 text-sm w-52"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Password</label>
              <input
                type="password"
                value={newUser.password}
                onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
                className="border rounded px-3 py-1.5 text-sm w-40"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-gray-600 mb-1">Role</label>
              <select
                value={newUser.role}
                onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                className="border rounded px-3 py-1.5 text-sm"
              >
                {['ciso', 'analyst', 'it_admin', 'executive'].map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </div>
            <button
              onClick={addUser}
              className="bg-brand-800 text-white px-4 py-1.5 rounded-lg text-sm hover:bg-brand-700"
            >
              Create User
            </button>
            {userError && <p className="text-xs text-red-600 self-center">{userError}</p>}
          </div>

          <div className="bg-white rounded-xl border shadow-sm overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-gray-50 text-xs text-gray-500 uppercase tracking-wide">
                <tr>
                  <th className="px-4 py-2 text-left">Email</th>
                  <th className="px-4 py-2 text-left">Role</th>
                  <th className="px-4 py-2 text-left">Last Login</th>
                  <th className="px-4 py-2 text-left">Action</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} className="border-b hover:bg-gray-50">
                    <td className="px-4 py-2 text-xs">{u.email}</td>
                    <td className="px-4 py-2">
                      <span className="text-xs bg-blue-50 text-blue-700 px-1.5 py-0.5 rounded font-medium">{u.role}</span>
                    </td>
                    <td className="px-4 py-2 text-xs text-gray-400">
                      {u.last_login ? new Date(u.last_login).toLocaleDateString() : 'Never'}
                    </td>
                    <td className="px-4 py-2">
                      <button
                        onClick={() => removeUser(u.id)}
                        className="text-xs text-red-500 hover:underline"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
