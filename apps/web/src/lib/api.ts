// PhantomMesh API client — typed wrappers for all backend endpoints.

import { clearSession, getToken, redirectToLogin, setSession } from "./auth";

export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080";

export interface Honeypot {
  id: string;
  name: string;
  type: "cowrie" | "opencanary" | "fake_admin" | "custom_api";
  protocol: "ssh" | "http" | "https" | "ftp" | "telnet";
  status: "pending" | "deploying" | "active" | "degraded" | "stopped" | "error" | "mutating";
  container_id: string;
  container_name: string;
  external_port: number;
  internal_port: number;
  description: string;
  tags: string[];
  interaction_count: number;
  session_count: number;
  last_interaction: string | null;
  deployed_at: string | null;
  created_at: string;
  updated_at: string;
  config: Record<string, unknown>;
}

export interface Session {
  id: string;
  honeypot_id: string;
  attacker_ip: string;
  attacker_port: number;
  protocol: string;
  status: "active" | "closed" | "suspicious" | "blocked";
  username: string;
  password: string;
  client_version: string;
  user_agent: string;
  geo_country: string;
  geo_city: string;
  asn: string;
  asn_org: string;
  threat_score: number;
  tags: string[];
  fingerprint: string;
  sophistication: string;
  behavioral_summary: string;
  event_count: number;
  started_at: string;
  last_activity_at: string;
  closed_at: string | null;
  duration_seconds: number | null;
}

export interface TelemetryEvent {
  id: string;
  session_id: string;
  honeypot_id: string;
  source: string;
  event_type: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  attacker_ip: string;
  protocol: string;
  command: string;
  username: string;
  password: string;
  http_method: string;
  http_path: string;
  user_agent: string;
  mitre_tactic: string;
  mitre_technique: string;
  file_path?: string;
  auth_success?: boolean;
  timestamp: string;
}

export interface DeceptionTemplate {
  id: string;
  name: string;
  description: string;
  type: string;
  protocol: string;
  image_name: string;
  default_port: number;
  tags: string[];
  config: Record<string, unknown>;
}

export interface TopologyGraph {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface TopologyNode {
  id: string;
  label: string;
  type: "honeypot" | "attacker" | "internet" | "gateway";
  status: string;
  metadata: Record<string, unknown>;
  position: { x: number; y: number };
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  label: string;
  weight: number;
}

export interface DeployRequest {
  name: string;
  type: string;
  protocol: string;
  external_port: number;
  description: string;
  config: Record<string, unknown>;
  tags: string[];
}

export interface Alert {
  id: string;
  session_id: string;
  honeypot_id: string;
  title: string;
  description: string;
  severity: TelemetryEvent["severity"];
  event_ids: string[];
  mitre_tactic?: string;
  mitre_technique?: string;
  is_resolved: boolean;
  created_at: string;
  resolved_at?: string | null;
}

export interface LabelCount {
  label: string;
  count: number;
}

export interface TechniqueCount {
  technique: string;
  tactic: string;
  count: number;
}

export interface AttackerProfile {
  ip: string;
  sessions: number;
  events: number;
  max_threat_score: number;
  sophistication: string;
  country: string;
  asn_org: string;
  honeypots: number;
  first_seen: string;
  last_seen: string;
}

export interface FingerprintCluster {
  fingerprint: string;
  sophistication: string;
  sessions: number;
  ips: string[];
  max_threat_score: number;
}

export interface IntelligenceSummary {
  unique_attackers: number;
  total_sessions: number;
  active_sessions: number;
  total_events: number;
  open_alerts: number;
  sophistication: LabelCount[];
  techniques: TechniqueCount[];
  event_types: LabelCount[];
  top_attackers: AttackerProfile[];
  clusters: FingerprintCluster[];
  top_credentials: { username: string; password: string; count: number }[];
  top_commands: LabelCount[];
  generated_at: string;
}

export interface AttackerDetail {
  ip: string;
  sessions: Session[];
  related_by_target: string[];
  related_by_fingerprint: string[];
}

// ── Generic fetch helper ────────────────────────────────────────────────────

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function apiRequest(path: string, options: RequestInit = {}): Promise<Response> {
  const token = getToken();
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401) {
    clearSession();
    redirectToLogin();
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ message: res.statusText }));
    throw new ApiError(err.message || `API error ${res.status}`, res.status);
  }
  return res;
}

async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await apiRequest(path, options);
  if (res.status === 204) return undefined as T;
  return res.json();
}

// ── Auth API ────────────────────────────────────────────────────────────────

export const authApi = {
  login: async (username: string, password: string) => {
    const res = await fetch(`${API_BASE}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(body.message || "Login failed", res.status);
    setSession(body.token, body.user, body.expires_at);
    return body as { token: string; user: string; expires_at: string };
  },
  me: () => apiFetch<{ user: string; role: string }>("/api/v1/auth/me"),
};

// ── Honeypot API ────────────────────────────────────────────────────────────

export const honeypotApi = {
  list: () => apiFetch<{ honeypots: Honeypot[]; total: number }>("/api/v1/honeypots"),

  getById: (id: string) => apiFetch<Honeypot>(`/api/v1/honeypots/${id}`),

  deploy: (req: DeployRequest) =>
    apiFetch<Honeypot>("/api/v1/honeypots", {
      method: "POST",
      body: JSON.stringify(req),
    }),

  stop: (id: string) =>
    apiFetch<{ message: string }>(`/api/v1/honeypots/${id}/stop`, { method: "POST" }),

  restart: (id: string) =>
    apiFetch<Honeypot>(`/api/v1/honeypots/${id}/restart`, { method: "POST" }),

  rotate: (id: string) =>
    apiFetch<{ message: string; changes: Record<string, string> }>(`/api/v1/honeypots/${id}/rotate`, {
      method: "POST",
    }),

  delete: (id: string) => apiFetch<void>(`/api/v1/honeypots/${id}`, { method: "DELETE" }),

  getSessions: (id: string) =>
    apiFetch<{ sessions: Session[]; total: number }>(`/api/v1/honeypots/${id}/sessions`),
};

// ── Session API ─────────────────────────────────────────────────────────────

export const sessionApi = {
  listActive: () => apiFetch<{ sessions: Session[]; total: number }>("/api/v1/sessions"),

  listAll: (limit = 100) =>
    apiFetch<{ sessions: Session[]; total: number }>(`/api/v1/sessions?status=all&limit=${limit}`),

  getById: (id: string) => apiFetch<Session>(`/api/v1/sessions/${id}`),

  getEvents: (id: string, limit = 100) =>
    apiFetch<{ events: TelemetryEvent[]; total: number }>(
      `/api/v1/sessions/${id}/events?limit=${limit}`
    ),

  close: (id: string) =>
    apiFetch<{ message: string }>(`/api/v1/sessions/${id}/close`, { method: "POST" }),
};

// ── Telemetry API ───────────────────────────────────────────────────────────

export const telemetryApi = {
  listRecent: (limit = 50) =>
    apiFetch<{ events: TelemetryEvent[]; total: number }>(
      `/api/v1/telemetry/events?limit=${limit}`
    ),
};

// ── Templates API ───────────────────────────────────────────────────────────

export const templateApi = {
  list: () =>
    apiFetch<{ templates: DeceptionTemplate[]; total: number }>("/api/v1/templates"),
};

// ── Topology API ────────────────────────────────────────────────────────────

export const topologyApi = {
  getGraph: () => apiFetch<TopologyGraph>("/api/v1/topology"),
};

// ── Alerts API ──────────────────────────────────────────────────────────────

export const alertApi = {
  list: (status: "open" | "resolved" | "all" = "all", limit = 200) =>
    apiFetch<{ alerts: Alert[]; total: number; open: number }>(
      `/api/v1/alerts?status=${status}&limit=${limit}`
    ),
  resolve: (id: string) =>
    apiFetch<{ message: string }>(`/api/v1/alerts/${id}/resolve`, { method: "POST" }),
};

// ── Intelligence API ────────────────────────────────────────────────────────

export const intelligenceApi = {
  summary: () =>
    apiFetch<{ summary: IntelligenceSummary; ai_enabled: boolean }>("/api/v1/intelligence/summary"),
  attacker: (ip: string) =>
    apiFetch<AttackerDetail>(`/api/v1/intelligence/attackers/${encodeURIComponent(ip)}`),
  /** Downloads the STIX 2.1 bundle as a file. */
  downloadStix: async () => {
    const res = await apiRequest("/api/v1/intelligence/export/stix");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phantommesh-stix-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
