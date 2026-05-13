"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import dynamic from "next/dynamic";
import { Terminal, Clock, Globe, AlertTriangle, ChevronDown, X } from "lucide-react";
import { sessionApi, Session, TelemetryEvent } from "@/lib/api";
import {
  StatusBadge,
  SeverityBadge,
  ProtocolBadge,
  TimeAgo,
  PageHeader,
  EmptyState,
} from "@/components/ui";
import { useWebSocket } from "@/hooks/useWebSocket";
import { formatDistanceToNow } from "date-fns";

// Dynamically import the terminal to avoid SSR issues.
const SessionTerminal = dynamic(() => import("@/components/ui/SessionTerminal"), {
  ssr: false,
  loading: () => (
    <div
      style={{
        height: "400px",
        background: "#020408",
        borderRadius: "12px",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        color: "rgba(34,197,94,0.5)",
        fontFamily: "JetBrains Mono, monospace",
        fontSize: "13px",
      }}
    >
      Initializing terminal…
    </div>
  ),
});

export default function SessionsPage() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selected, setSelected] = useState<Session | null>(null);
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingEvents, setLoadingEvents] = useState(false);

  const { lastMessage } = useWebSocket();

  const fetchSessions = useCallback(async () => {
    try {
      const res = await sessionApi.listActive();
      setSessions(res.sessions || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchSessions();
    const interval = setInterval(fetchSessions, 8000);
    return () => clearInterval(interval);
  }, [fetchSessions]);

  useEffect(() => {
    if (lastMessage?.type === "session_update") fetchSessions();
  }, [lastMessage, fetchSessions]);

  const handleSelectSession = async (session: Session) => {
    setSelected(session);
    setLoadingEvents(true);
    try {
      const res = await sessionApi.getEvents(session.id, 100);
      setEvents((res.events || []).reverse()); // oldest first for terminal replay
    } finally {
      setLoadingEvents(false);
    }
  };

  const threatColor = (score: number) => {
    if (score >= 80) return "#f87171";
    if (score >= 50) return "#fb923c";
    if (score >= 30) return "#facc15";
    return "#4ade80";
  };

  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Session Intelligence"
        subtitle="Live attacker session tracking and interaction replay"
      />

      <div style={{ display: "grid", gridTemplateColumns: "340px 1fr", gap: "16px", alignItems: "start" }}>
        {/* Session List */}
        <div
          className="card"
          style={{ padding: 0, overflow: "hidden", position: "sticky", top: "20px" }}
        >
          <div
            style={{
              padding: "14px 18px",
              borderBottom: "1px solid var(--border-subtle)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <span style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-primary)" }}>
              Active Sessions
            </span>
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

          <div style={{ maxHeight: "calc(100vh - 200px)", overflowY: "auto" }}>
            {loading ? (
              <div style={{ padding: "40px", textAlign: "center", color: "var(--text-muted)", fontSize: "13px" }}>
                Loading sessions…
              </div>
            ) : sessions.length === 0 ? (
              <div style={{ padding: "40px", textAlign: "center", color: "var(--text-muted)", fontSize: "13px" }}>
                No active sessions
              </div>
            ) : (
              sessions.map((session) => (
                <div
                  key={session.id}
                  onClick={() => handleSelectSession(session)}
                  style={{
                    padding: "14px 18px",
                    borderBottom: "1px solid var(--border-subtle)",
                    cursor: "pointer",
                    background: selected?.id === session.id
                      ? "rgba(59,130,246,0.06)"
                      : "transparent",
                    borderLeft: selected?.id === session.id
                      ? "2px solid #3b82f6"
                      : "2px solid transparent",
                    transition: "all 0.1s",
                  }}
                  onMouseEnter={(e) => {
                    if (selected?.id !== session.id)
                      e.currentTarget.style.background = "rgba(255,255,255,0.02)";
                  }}
                  onMouseLeave={(e) => {
                    if (selected?.id !== session.id)
                      e.currentTarget.style.background = "transparent";
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "flex-start",
                      marginBottom: "6px",
                    }}
                  >
                    <div
                      className="font-mono"
                      style={{ fontSize: "13px", fontWeight: 700, color: "var(--text-primary)" }}
                    >
                      {session.attacker_ip}
                    </div>
                    <div
                      style={{
                        fontSize: "11px",
                        fontWeight: 700,
                        color: threatColor(session.threat_score),
                        background: `${threatColor(session.threat_score)}15`,
                        padding: "1px 6px",
                        borderRadius: "4px",
                      }}
                    >
                      TS: {session.threat_score}
                    </div>
                  </div>

                  <div style={{ display: "flex", gap: "6px", alignItems: "center", marginBottom: "4px" }}>
                    <ProtocolBadge protocol={session.protocol} />
                    <StatusBadge status={session.status} />
                  </div>

                  <div
                    style={{
                      fontSize: "11px",
                      color: "var(--text-muted)",
                      display: "flex",
                      justifyContent: "space-between",
                    }}
                  >
                    <span>{session.event_count} events</span>
                    <TimeAgo date={session.started_at} />
                  </div>

                  {session.username && (
                    <div
                      className="font-mono"
                      style={{
                        fontSize: "11px",
                        color: "rgba(251,146,60,0.8)",
                        marginTop: "4px",
                      }}
                    >
                      {session.username}:{session.password}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Session Detail */}
        <div>
          {!selected ? (
            <div
              className="card"
              style={{ padding: "60px 32px" }}
            >
              <EmptyState
                icon={<Terminal size={40} />}
                title="Select a session"
                description="Click on an active session to view the attacker's interactions, commands, and event timeline."
              />
            </div>
          ) : (
            <>
              {/* Session header */}
              <div
                className="card"
                style={{ padding: "20px 24px", marginBottom: "12px" }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    marginBottom: "16px",
                  }}
                >
                  <div>
                    <div
                      className="font-mono"
                      style={{ fontSize: "20px", fontWeight: 700, color: "var(--text-primary)", marginBottom: "6px" }}
                    >
                      {selected.attacker_ip}
                    </div>
                    <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                      <ProtocolBadge protocol={selected.protocol} />
                      <StatusBadge status={selected.status} />
                      {selected.geo_country && (
                        <span style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                          <Globe size={11} style={{ display: "inline", marginRight: "3px" }} />
                          {selected.geo_country}
                        </span>
                      )}
                    </div>
                  </div>
                  <button
                    onClick={() => setSelected(null)}
                    className="btn btn-secondary"
                    style={{ padding: "6px" }}
                  >
                    <X size={14} />
                  </button>
                </div>

                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(4, 1fr)",
                    gap: "16px",
                  }}
                >
                  {[
                    { label: "Threat Score", value: selected.threat_score, color: threatColor(selected.threat_score) },
                    { label: "Events", value: selected.event_count },
                    { label: "Duration", value: selected.duration_seconds ? `${selected.duration_seconds}s` : "—" },
                    {
                      label: "Started",
                      value: formatDistanceToNow(new Date(selected.started_at), { addSuffix: true }),
                    },
                  ].map(({ label, value, color }) => (
                    <div key={label}>
                      <div style={{ fontSize: "10px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "4px" }}>
                        {label}
                      </div>
                      <div style={{ fontSize: "16px", fontWeight: 700, color: (color as string) || "var(--text-primary)" }}>
                        {value}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Intelligence Summary */}
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", marginBottom: "12px" }}>
                <div className="card" style={{ padding: "16px 20px" }}>
                   <div style={{ fontSize: "10px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "8px" }}>
                     Attacker Fingerprint
                   </div>
                   <div className="font-mono" style={{ fontSize: "14px", color: "#a78bfa", fontWeight: 700 }}>
                     {selected.fingerprint || "FINGERPRINTING_PENDING"}
                   </div>
                   <div style={{ marginTop: "12px", display: "flex", gap: "8px" }}>
                      <span style={{ fontSize: "10px", background: "rgba(167,139,250,0.1)", border: "1px solid rgba(167,139,250,0.2)", color: "#a78bfa", padding: "2px 6px", borderRadius: "4px", fontWeight: 700 }}>
                        {selected.sophistication?.toUpperCase() || "UNKNOWN SOPHISTICATION"}
                      </span>
                   </div>
                </div>
                <div className="card" style={{ padding: "16px 20px", borderLeft: "4px solid #3b82f6" }}>
                   <div style={{ fontSize: "10px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "8px" }}>
                     Strategic Summary
                   </div>
                   <p style={{ fontSize: "12px", color: "var(--text-primary)", lineHeight: "1.5", margin: 0 }}>
                     {selected.behavioral_summary || "Observing attacker behavior... Behavioral intelligence will appear here once significant activity is detected."}
                   </p>
                </div>
              </div>

              {/* xterm.js terminal replay */}
              <div style={{ marginBottom: "12px" }}>
                <SessionTerminal events={events} loading={loadingEvents} />
              </div>

              {/* Event timeline */}
              <div className="card" style={{ padding: 0, overflow: "hidden" }}>
                <div
                  style={{
                    padding: "14px 20px",
                    borderBottom: "1px solid var(--border-subtle)",
                    fontSize: "13px",
                    fontWeight: 600,
                    color: "var(--text-primary)",
                    display: "flex",
                    alignItems: "center",
                    gap: "8px",
                  }}
                >
                  <AlertTriangle size={14} color="var(--text-muted)" />
                  Event Timeline
                </div>
                <div style={{ maxHeight: "400px", overflowY: "auto" }}>
                  {loadingEvents ? (
                    <div style={{ padding: "40px", textAlign: "center", color: "var(--text-muted)", fontSize: "13px" }}>
                      Loading events…
                    </div>
                  ) : events.length === 0 ? (
                    <div style={{ padding: "40px", textAlign: "center", color: "var(--text-muted)", fontSize: "13px" }}>
                      No events recorded yet
                    </div>
                  ) : (
                    [...events].reverse().map((event) => (
                      <div
                        key={event.id}
                        style={{
                          padding: "10px 20px",
                          borderBottom: "1px solid rgba(255,255,255,0.03)",
                          display: "flex",
                          gap: "12px",
                          alignItems: "flex-start",
                        }}
                      >
                        <SeverityBadge severity={event.severity} size="sm" />
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div
                            style={{
                              fontSize: "12px",
                              fontWeight: 600,
                              color: "var(--text-primary)",
                              marginBottom: "2px",
                            }}
                          >
                            {event.event_type.replace(/_/g, " ")}
                            {event.mitre_tactic && (
                              <span
                                style={{
                                  marginLeft: "8px",
                                  fontSize: "10px",
                                  color: "rgba(168,85,247,0.8)",
                                  fontWeight: 400,
                                }}
                              >
                                {event.mitre_tactic} · {event.mitre_technique}
                              </span>
                            )}
                          </div>
                          {event.command && (
                            <div
                              className="font-mono"
                              style={{
                                fontSize: "11px",
                                color: "#4ade80",
                                background: "rgba(34,197,94,0.05)",
                                padding: "2px 6px",
                                borderRadius: "4px",
                                marginTop: "2px",
                              }}
                            >
                              $ {event.command}
                            </div>
                          )}
                          {event.username && (
                            <div
                              className="font-mono"
                              style={{ fontSize: "11px", color: "#fb923c", marginTop: "2px" }}
                            >
                              {event.username}:{event.password}
                            </div>
                          )}
                          {event.http_path && (
                            <div
                              className="font-mono"
                              style={{ fontSize: "11px", color: "#60a5fa", marginTop: "2px" }}
                            >
                              {event.http_method} {event.http_path}
                            </div>
                          )}
                        </div>
                        <div style={{ flexShrink: 0 }}>
                          <TimeAgo date={event.timestamp} />
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
