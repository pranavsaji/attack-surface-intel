import axios from 'axios'

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000'

export const api = axios.create({
  baseURL: API_BASE,
})

// Attach JWT on every request
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Redirect to login on 401
api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

// ─── Auth ────────────────────────────────────────────────────────────────────
export const login = (email: string, password: string) => {
  const form = new URLSearchParams({ username: email, password })
  return api.post('/auth/login', form.toString(), {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  })
}

// ─── Assets ──────────────────────────────────────────────────────────────────
export const getAssets = (params = {}) => api.get('/assets', { params })
export const getAssetSummary = () => api.get('/assets/summary')
export const patchAsset = (id: number, data: object) => api.patch(`/assets/${id}`, data)

// ─── Risks ───────────────────────────────────────────────────────────────────
export const getRisks = (params = {}) => api.get('/risks', { params })
export const getRiskSummary = () => api.get('/risks/summary')

// ─── Dark Web ────────────────────────────────────────────────────────────────
export const getDarkwebAlerts = (params = {}) => api.get('/darkweb/alerts', { params })
export const acknowledgeAlert = (id: number) => api.patch(`/darkweb/alerts/${id}/acknowledge`)
export const getCredentialExposures = (params = {}) => api.get('/darkweb/credentials', { params })
export const initiateReset = (id: number) => api.post(`/darkweb/credentials/${id}/reset`)

// ─── Brand ───────────────────────────────────────────────────────────────────
export const getBrandAlerts = (params = {}) => api.get('/brand/alerts', { params })
export const initiateTakedown = (id: number) => api.post(`/brand/takedown/${id}`)
export const getTakedownStatus = (id: number) => api.get(`/brand/takedown/${id}/status`)

// ─── Vulnerabilities ─────────────────────────────────────────────────────────
export const getVulns = (params = {}) => api.get('/vulns', { params })
export const getVuln = (id: number) => api.get(`/vulns/${id}`)
export const createTicket = (id: number) => api.post(`/vulns/${id}/ticket`)
export const updateVulnStatus = (id: number, status: string) =>
  api.patch(`/vulns/${id}/status`, null, { params: { new_status: status } })

// ─── Scan ────────────────────────────────────────────────────────────────────
export const triggerScan = (scan_type = 'FULL') => api.post('/scan/trigger', { scan_type })
export const getScanStatus = () => api.get('/scan/status')

// ─── Reports ─────────────────────────────────────────────────────────────────
export const generateReport = (report_type: string, period_days = 7) =>
  api.post('/reports/generate', { report_type, period_days })
export const getReports = () => api.get('/reports')
export const getReportDownloadUrl = (id: number) => `${API_BASE}/reports/${id}/download`

// ─── Settings ────────────────────────────────────────────────────────────────
export const getWatchlist = () => api.get('/settings/watchlist')
export const addKeyword = (data: object) => api.post('/settings/watchlist', data)
export const deleteKeyword = (id: number) => api.delete(`/settings/watchlist/${id}`)
export const getAlertConfig = () => api.get('/settings/alerts')
export const updateAlertConfig = (data: object) => api.put('/settings/alerts', data)
export const getUsers = () => api.get('/settings/users')
export const createUser = (data: object) => api.post('/settings/users', data)
export const deleteUser = (id: number) => api.delete(`/settings/users/${id}`)
