import * as SecureStore from "expo-secure-store";

const BASE_URL_KEY = "apex_base_url";
const TOKEN_KEY = "apex_token";

export async function getBaseUrl(): Promise<string> {
  return (await SecureStore.getItemAsync(BASE_URL_KEY)) ?? "http://localhost:8000";
}

export async function setBaseUrl(url: string): Promise<void> {
  await SecureStore.setItemAsync(BASE_URL_KEY, url);
}

export async function getToken(): Promise<string | null> {
  return SecureStore.getItemAsync(TOKEN_KEY);
}

export async function setToken(token: string): Promise<void> {
  await SecureStore.setItemAsync(TOKEN_KEY, token);
}

export async function clearToken(): Promise<void> {
  await SecureStore.deleteItemAsync(TOKEN_KEY);
}

async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const base = await getBaseUrl();
  const token = await getToken();

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string>),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const resp = await fetch(`${base}${path}`, { ...options, headers });

  if (resp.status === 401) {
    await clearToken();
    throw new Error("Unauthorized — please log in again");
  }
  if (!resp.ok) {
    const err = await resp.text();
    throw new Error(err || `HTTP ${resp.status}`);
  }
  return resp.json() as Promise<T>;
}

// ── Auth ──────────────────────────────────────────────────────────────────────

export async function login(username: string, password: string): Promise<void> {
  const form = new URLSearchParams();
  form.append("username", username);
  form.append("password", password);

  const base = await getBaseUrl();
  const resp = await fetch(`${base}/api/v1/auth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  if (!resp.ok) throw new Error("Invalid credentials");
  const data = await resp.json();
  await setToken(data.access_token);
}

export async function logout(): Promise<void> {
  await clearToken();
}

export async function getMe() {
  return request<{ username: string; role: string; email: string }>("/api/v1/auth/me");
}

// ── Dashboard ─────────────────────────────────────────────────────────────────

export async function getDashboardOverview(hours = 24) {
  return request<{
    total_events: number;
    total_alerts: number;
    open_alerts: number;
    critical_alerts: number;
    events_per_hour: Array<{ hour: string; count: number }>;
    top_sources: Array<{ source: string; count: number }>;
  }>(`/api/v1/dashboard/overview?hours=${hours}`);
}

// ── Alerts ────────────────────────────────────────────────────────────────────

export interface Alert {
  alert_id: string;
  title: string;
  severity_label: string;
  severity: number;
  status: string;
  entity: string;
  risk_score: number;
  first_seen: string;
  last_seen: string;
  description: string;
  mitre_technique_ids: string[];
  kill_chain_stage: string;
}

export async function getAlerts(params: {
  status?: string;
  severity_label?: string;
  limit?: number;
  offset?: number;
}) {
  const qs = new URLSearchParams();
  if (params.status) qs.set("status", params.status);
  if (params.severity_label) qs.set("severity_label", params.severity_label);
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset) qs.set("offset", String(params.offset));
  return request<{ items: Alert[]; total: number }>(`/api/v1/alerts/?${qs}`);
}

export async function updateAlertStatus(alertId: string, status: string) {
  return request(`/api/v1/alerts/${alertId}`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
}

// ── Events ────────────────────────────────────────────────────────────────────

export interface Event {
  event_id: string;
  timestamp_utc: string;
  host_name: string;
  src_ip: string;
  event_type: string;
  severity_label: string;
  severity: number;
  user: string;
  outcome: string;
  raw_log: string;
}

export async function getEvents(params: {
  hours?: number;
  severity_min?: number;
  limit?: number;
  search?: string;
}) {
  const qs = new URLSearchParams();
  if (params.hours) qs.set("hours", String(params.hours));
  if (params.severity_min) qs.set("severity_min", String(params.severity_min));
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.search) qs.set("search", params.search);
  return request<{ items: Event[]; total: number }>(`/api/v1/events/?${qs}`);
}

// ── Compliance ────────────────────────────────────────────────────────────────

export async function getComplianceOverview(hours = 720) {
  return request<{
    frameworks: {
      pci_dss: { name: string; summary: ComplianceSummary };
      hipaa: { name: string; summary: ComplianceSummary };
      soc2: { name: string; summary: ComplianceSummary };
    };
  }>(`/api/v1/compliance/overview?hours=${hours}`);
}

export interface ComplianceSummary {
  total: number;
  pass: number;
  warn: number;
  fail: number;
  compliance_pct: number;
}

// ── LLM ───────────────────────────────────────────────────────────────────────

export async function triageAlert(alertId: string, question?: string) {
  return request<{ answer: string; model: string }>("/api/v1/llm/triage", {
    method: "POST",
    body: JSON.stringify({ alert_id: alertId, question }),
  });
}

// ── System ────────────────────────────────────────────────────────────────────

export async function getSystemInfo() {
  return request<{
    version: string;
    rules_loaded: number;
    events_24h: number;
    threat_intel: { ip_count: number; domain_count: number };
    ollama_enabled: boolean;
  }>("/api/v1/system/info");
}
