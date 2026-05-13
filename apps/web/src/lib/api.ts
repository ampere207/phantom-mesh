// PhantomMesh API client — typed wrappers for all backend endpoints.

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080";

export interface Honeypot {
  id: string;
  name: string;
  type: "cowrie" | "opencanary" | "fake_admin" | "custom_api";
  protocol: "ssh" | "http" | "https" | "ftp" | "telnet";
  status: "pending" | "deploying" | "active" | "degraded" | "stopped" | "error";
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
  threat_score: number;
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

// ── Generic fetch helper ────────────────────────────────────────────────────

async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ message: res.statusText }));
    throw new Error(err.message || `API error ${res.status}`);
  }
  return res.json();
}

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

  delete: (id: string) =>
    fetch(`${API_BASE}/api/v1/honeypots/${id}`, { method: "DELETE" }),

  getSessions: (id: string) =>
    apiFetch<{ sessions: Session[]; total: number }>(`/api/v1/honeypots/${id}/sessions`),
};

// ── Session API ─────────────────────────────────────────────────────────────

export const sessionApi = {
  listActive: () => apiFetch<{ sessions: Session[]; total: number }>("/api/v1/sessions"),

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
