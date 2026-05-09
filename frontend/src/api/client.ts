const BASE = import.meta.env.VITE_API_URL || ''

function getToken(): string | null {
  return localStorage.getItem('apex_token')
}

export function setToken(token: string): void {
  localStorage.setItem('apex_token', token)
}

export function clearToken(): void {
  localStorage.removeItem('apex_token')
  localStorage.removeItem('apex_user')
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  }
  if (token) headers['Authorization'] = `Bearer ${token}`

  const res = await fetch(`${BASE}${path}`, { ...options, headers })

  if (res.status === 401) {
    clearToken()
    window.location.href = '/login'
    throw new Error('Unauthorized')
  }

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || 'Request failed')
  }

  return res.json()
}

// Auth
export const login = (username: string, password: string) => {
  const body = new URLSearchParams({ username, password })
  return fetch(`${BASE}/api/v1/auth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  }).then(async r => {
    if (!r.ok) throw new Error('Invalid credentials')
    return r.json()
  })
}

export const getMe = () => request('/api/v1/auth/me')

// Dashboard
export const getDashboardOverview = (hours = 24) =>
  request(`/api/v1/dashboard/overview?hours=${hours}`)

export const getExecutiveSummary = () =>
  request('/api/v1/dashboard/executive')

export const getThreatIntelStats = () =>
  request('/api/v1/dashboard/threat-intel')

// Events
export const getEvents = (params: Record<string, unknown> = {}) => {
  const qs = new URLSearchParams(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)])
  )
  return request(`/api/v1/events/?${qs}`)
}

export const getEventStats = (hours = 24) =>
  request(`/api/v1/events/stats?hours=${hours}`)

// Alerts
export const getAlerts = (params: Record<string, unknown> = {}) => {
  const qs = new URLSearchParams(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)])
  )
  return request(`/api/v1/alerts/?${qs}`)
}

export const getAlertSummary = () => request('/api/v1/alerts/summary')

export const getAlert = (id: string) => request(`/api/v1/alerts/${id}`)

export const updateAlert = (id: string, data: Record<string, unknown>) =>
  request(`/api/v1/alerts/${id}`, { method: 'PATCH', body: JSON.stringify(data) })

export const escalateAlert = (id: string, data: Record<string, unknown>) =>
  request(`/api/v1/alerts/${id}/escalate`, { method: 'POST', body: JSON.stringify(data) })

export const suppressAlert = (id: string) =>
  request(`/api/v1/alerts/${id}/suppress`, { method: 'POST' })

// Cases
export const getCases = (params: Record<string, unknown> = {}) => {
  const qs = new URLSearchParams(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)])
  )
  return request(`/api/v1/cases/?${qs}`)
}

export const getCaseSummary = () => request('/api/v1/cases/summary')
export const getCase = (id: string) => request(`/api/v1/cases/${id}`)
export const createCase = (data: Record<string, unknown>) =>
  request('/api/v1/cases/', { method: 'POST', body: JSON.stringify(data) })
export const updateCase = (id: string, data: Record<string, unknown>) =>
  request(`/api/v1/cases/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
export const addCaseNote = (id: string, text: string) =>
  request(`/api/v1/cases/${id}/notes`, { method: 'POST', body: JSON.stringify({ text }) })
export const closeCase = (id: string, disposition: string) =>
  request(`/api/v1/cases/${id}/close`, { method: 'POST', body: JSON.stringify({ disposition }) })

// Rules
export const getRules = (params: Record<string, unknown> = {}) => {
  const qs = new URLSearchParams(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)])
  )
  return request(`/api/v1/rules/?${qs}`)
}
export const getRuleStats = () => request('/api/v1/rules/stats')
export const getRule = (id: string) => request(`/api/v1/rules/${id}`)
export const createRule = (data: Record<string, unknown>) =>
  request('/api/v1/rules/', { method: 'POST', body: JSON.stringify(data) })
export const updateRule = (id: string, data: Record<string, unknown>) =>
  request(`/api/v1/rules/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
export const deleteRule = (id: string) =>
  request(`/api/v1/rules/${id}`, { method: 'DELETE' })
export const testRule = (rule_yaml: string, test_event: Record<string, unknown>) =>
  request('/api/v1/rules/test', { method: 'POST', body: JSON.stringify({ rule_yaml, test_event }) })

// Assets
export const getAssets = (params: Record<string, unknown> = {}) => {
  const qs = new URLSearchParams(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)])
  )
  return request(`/api/v1/assets/?${qs}`)
}
export const getAssetSummary = () => request('/api/v1/assets/summary')
export const getAsset = (id: string) => request(`/api/v1/assets/${id}`)

// System
export const getSystemInfo = () => request('/api/v1/system/info')
export const getHealth = () => request('/health')

// WebSocket
export function createEventStream(onEvent: (event: Record<string, unknown>) => void): () => void {
  const wsUrl = `${BASE.replace('http', 'ws')}/api/v1/events/stream`
  let ws: WebSocket | null = null
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null

  function connect() {
    ws = new WebSocket(wsUrl)
    ws.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data)
        if (data.type !== 'ping') onEvent(data)
      } catch {}
    }
    ws.onclose = () => {
      reconnectTimer = setTimeout(connect, 3000)
    }
    ws.onerror = () => ws?.close()
  }

  connect()

  return () => {
    if (reconnectTimer) clearTimeout(reconnectTimer)
    ws?.close()
  }
}
