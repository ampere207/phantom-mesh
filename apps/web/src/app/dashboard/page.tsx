"use client";

import { useEffect, useState, useCallback } from "react";
import {
  Shield,
  Terminal,
  Activity,
  AlertTriangle,
  Zap,
  RefreshCw,
  Clock,
} from "lucide-react";
import {
  honeypotApi,
  sessionApi,
  telemetryApi,
  Honeypot,
  Session,
  TelemetryEvent,
} from "@/lib/api";
import { useWebSocket } from "@/hooks/useWebSocket";
import {
  StatCard,
  StatusBadge,
  SeverityBadge,
  ProtocolBadge,
  TimeAgo,
  PageHeader,
} from "@/components/ui";

export default function DashboardPage() {
  const [honeypots, setHoneypots] = useState<Honeypot[]>([]);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [loading, setLoading] = useState(true);

  const { lastMessage, isConnected } = useWebSocket();

  const fetchData = useCallback(async () => {
    try {
      const [hp, sess, evts] = await Promise.allSettled([
        honeypotApi.list(),
        sessionApi.listActive(),
        telemetryApi.listRecent(30),
      ]);

      if (hp.status === "fulfilled") setHoneypots(hp.value.honeypots || []);
      if (sess.status === "fulfilled") setSessions(sess.value.sessions || []);
      if (evts.status === "fulfilled") setEvents(evts.value.events || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 15000);
    return () => clearInterval(interval);
  }, [fetchData]);

  // Reflect live WebSocket updates.
  useEffect(() => {
    if (!lastMessage) return;
    if (lastMessage.type === "session_update") fetchData();
    if (lastMessage.type === "status_update") fetchData();
  }, [lastMessage, fetchData]);

  const activeHoneypots = honeypots.filter((h) => h.status === "active");
  const totalInteractions = honeypots.reduce((s, h) => s + h.interaction_count, 0);
  const criticalEvents = events.filter((e) => e.severity === "critical" || e.severity === "high");

  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Operations Dashboard"
        subtitle="Real-time deception infrastructure overview"
        actions={
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "6px",
                fontSize: "12px",
                color: isConnected ? "#4ade80" : "#f87171",
              }}
            >
              <span
                className={`status-dot ${isConnected ? "active" : "error"}`}
                style={{ width: "6px", height: "6px" }}
              />
              {isConnected ? "Live" : "Disconnected"}
            </div>
            <button
              onClick={fetchData}
              className="btn btn-secondary"
              style={{ padding: "6px 12px" }}
            >
              <RefreshCw size={13} />
              Refresh
            </button>
          </div>
        }
      />

      {/* Stat Cards */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(4, 1fr)",
          gap: "16px",
          marginBottom: "24px",
        }}
      >
        <StatCard
          label="Active Honeypots"
          value={loading ? "—" : activeHoneypots.length}
          sub={`${honeypots.length} total deployed`}
          color="#4ade80"
          icon={<Shield size={22} />}
        />
        <StatCard
          label="Active Sessions"
          value={loading ? "—" : sessions.length}
          sub="live attacker sessions"
          color="#60a5fa"
          icon={<Terminal size={22} />}
        />
        <StatCard
          label="Total Interactions"
          value={loading ? "—" : totalInteractions.toLocaleString()}
          sub="across all services"
          color="#a78bfa"
          icon={<Activity size={22} />}
        />
        <StatCard
          label="High-Severity Events"
          value={loading ? "—" : criticalEvents.length}
          sub="in last 50 events"
          color="#f87171"
          icon={<AlertTriangle size={22} />}
        />
      </div>

      {/* Main content row */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "16px",
          marginBottom: "16px",
        }}
      >
        {/* Active Sessions */}
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          <div
            style={{
              padding: "16px 20px",
              borderBottom: "1px solid var(--border-subtle)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Terminal size={15} color="var(--text-muted)" />
              <span style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-primary)" }}>
                Active Sessions
              </span>
            </div>
            <span
              style={{
                fontSize: "11px",
                fontWeight: 700,
                background: "rgba(59,130,246,0.1)",
                border: "1px solid rgba(59,130,246,0.2)",
                color: "#60a5fa",
                padding: "2px 8px",
                borderRadius: "4px",
              }}
            >
              {sessions.length}
            </span>
          </div>
          <div style={{ maxHeight: "340px", overflowY: "auto" }}>
            {sessions.length === 0 ? (
              <div
                style={{
                  padding: "40px",
                  textAlign: "center",
                  color: "var(--text-muted)",
                  fontSize: "13px",
                }}
              >
                No active sessions
              </div>
            ) : (
              sessions.slice(0, 8).map((session) => (
                <div
                  key={session.id}
                  style={{
                    padding: "12px 20px",
                    borderBottom: "1px solid var(--border-subtle)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    transition: "background 0.1s",
                  }}
                  onMouseEnter={(e) =>
                    (e.currentTarget.style.background = "rgba(255,255,255,0.03)")
                  }
                  onMouseLeave={(e) => (e.currentTarget.style.background = "transparent")}
                >
                  <div>
                    <div
                      className="font-mono"
                      style={{
                        fontSize: "13px",
                        fontWeight: 600,
                        color: "var(--text-primary)",
                        marginBottom: "3px",
                      }}
                    >
                      {session.attacker_ip}
                    </div>
                    <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                      <ProtocolBadge protocol={session.protocol} />
                      <TimeAgo date={session.started_at} />
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <div
                      style={{
                        fontSize: "11px",
                        color: session.threat_score > 60 ? "#f87171" : "var(--text-muted)",
                        fontWeight: 600,
                      }}
                    >
                      TS: {session.threat_score}
                    </div>
                    <StatusBadge status={session.status} />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Live Event Feed */}
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          <div
            style={{
              padding: "16px 20px",
              borderBottom: "1px solid var(--border-subtle)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Zap size={15} color="var(--text-muted)" />
              <span style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-primary)" }}>
                Live Telemetry
              </span>
            </div>
            {isConnected && (
              <span
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "5px",
                  fontSize: "11px",
                  color: "#4ade80",
                }}
              >
                <span className="status-dot active" style={{ width: "5px", height: "5px" }} />
                Streaming
              </span>
            )}
          </div>
          <div style={{ maxHeight: "340px", overflowY: "auto" }}>
            {events.length === 0 ? (
              <div
                style={{
                  padding: "40px",
                  textAlign: "center",
                  color: "var(--text-muted)",
                  fontSize: "13px",
                }}
              >
                Waiting for events…
              </div>
            ) : (
              events.slice(0, 20).map((event) => (
                <div
                  key={event.id}
                  style={{
                    padding: "10px 20px",
                    borderBottom: "1px solid var(--border-subtle)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    gap: "12px",
                  }}
                >
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: "flex", gap: "6px", alignItems: "center", marginBottom: "3px" }}>
                      <SeverityBadge severity={event.severity} size="sm" />
                      <span
                        style={{
                          fontSize: "12px",
                          fontWeight: 500,
                          color: "var(--text-primary)",
                        }}
                      >
                        {event.event_type.replace("_", " ")}
                      </span>
                    </div>
                    <div
                      className="font-mono"
                      style={{
                        fontSize: "11px",
                        color: "var(--text-muted)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {event.attacker_ip || "—"} → {event.command || event.http_path || event.source}
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "4px", flexShrink: 0 }}>
                    <Clock size={10} color="var(--text-muted)" />
                    <span style={{ fontSize: "10px", color: "var(--text-muted)" }}>
                      <TimeAgo date={event.timestamp} />
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Honeypot Status Grid */}
      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <div
          style={{
            padding: "16px 20px",
            borderBottom: "1px solid var(--border-subtle)",
            display: "flex",
            alignItems: "center",
            gap: "8px",
          }}
        >
          <Shield size={15} color="var(--text-muted)" />
          <span style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-primary)" }}>
            Deceptive Services
          </span>
        </div>
        {honeypots.length === 0 ? (
          <div
            style={{
              padding: "40px",
              textAlign: "center",
              color: "var(--text-muted)",
              fontSize: "13px",
            }}
          >
            No honeypots deployed — go to{" "}
            <a href="/honeypots" style={{ color: "var(--brand-primary)" }}>
              Honeypot Management
            </a>{" "}
            to deploy your first deceptive service.
          </div>
        ) : (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))",
              gap: "1px",
              background: "var(--border-subtle)",
            }}
          >
            {honeypots.map((hp) => (
              <div
                key={hp.id}
                style={{
                  background: "var(--bg-card)",
                  padding: "16px 20px",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    marginBottom: "8px",
                  }}
                >
                  <div>
                    <div
                      style={{
                        fontSize: "13px",
                        fontWeight: 600,
                        color: "var(--text-primary)",
                        marginBottom: "3px",
                      }}
                    >
                      {hp.name}
                    </div>
                    <div style={{ display: "flex", gap: "5px" }}>
                      <ProtocolBadge protocol={hp.protocol} />
                    </div>
                  </div>
                  <StatusBadge status={hp.status} />
                </div>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: "8px",
                    marginTop: "12px",
                  }}
                >
                  <div>
                    <div style={{ fontSize: "10px", color: "var(--text-muted)", marginBottom: "2px" }}>
                      INTERACTIONS
                    </div>
                    <div
                      style={{
                        fontSize: "15px",
                        fontWeight: 700,
                        color: "var(--text-primary)",
                        fontVariantNumeric: "tabular-nums",
                      }}
                    >
                      {hp.interaction_count.toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: "10px", color: "var(--text-muted)", marginBottom: "2px" }}>
                      PORT
                    </div>
                    <div
                      className="font-mono"
                      style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-secondary)" }}
                    >
                      :{hp.external_port}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
