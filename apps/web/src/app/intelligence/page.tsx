"use client";

import { useEffect, useState } from "react";
import { Activity, Brain, Download, ExternalLink, Fingerprint, Network, Target, Users, X } from "lucide-react";
import { AttackerDetail, IntelligenceSummary, intelligenceApi } from "@/lib/api";
import { useWebSocket } from "@/hooks/useWebSocket";
import { EmptyState, PageHeader, StatCard, TimeAgo } from "@/components/ui";

const SOPH_COLORS: Record<string, string> = {
  persistent_threat: "#f87171",
  interactive_human: "#fb923c",
  brute_forcer: "#facc15",
  automated_scanner: "#60a5fa",
  unknown_probe: "#94a3b8",
  unclassified: "#64748b",
};

function mitreUrl(technique: string) {
  return `https://attack.mitre.org/techniques/${technique.replace(".", "/")}/`;
}

function scoreColor(score: number) {
  if (score >= 80) return "#f87171";
  if (score >= 60) return "#fb923c";
  if (score >= 30) return "#facc15";
  return "#4ade80";
}

const sectionTitle: React.CSSProperties = {
  fontSize: "13px",
  fontWeight: 600,
  color: "var(--text-primary)",
  marginBottom: "14px",
  display: "flex",
  alignItems: "center",
  gap: "8px",
};

const th: React.CSSProperties = {
  textAlign: "left",
  fontSize: "10px",
  fontWeight: 600,
  letterSpacing: "0.08em",
  textTransform: "uppercase",
  color: "var(--text-muted)",
  padding: "0 8px 8px",
};

const td: React.CSSProperties = {
  fontSize: "12px",
  color: "var(--text-secondary)",
  padding: "8px",
  borderTop: "1px solid var(--border-subtle)",
};

function Bars({ items, colorFor }: { items: { label: string; count: number }[]; colorFor?: (l: string) => string }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (items.length === 0) return <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>No data yet</div>;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
      {items.map((i) => (
        <div key={i.label}>
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", marginBottom: "4px" }}>
            <span style={{ color: "var(--text-secondary)" }}>{i.label.replace(/_/g, " ")}</span>
            <span className="font-mono" style={{ color: "var(--text-muted)" }}>{i.count}</span>
          </div>
          <div style={{ height: "6px", background: "rgba(255,255,255,0.05)", borderRadius: "3px", overflow: "hidden" }}>
            <div
              style={{
                width: `${(i.count / max) * 100}%`,
                height: "100%",
                background: colorFor ? colorFor(i.label) : "#60a5fa",
                borderRadius: "3px",
              }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

export default function IntelligencePage() {
  const [summary, setSummary] = useState<IntelligenceSummary | null>(null);
  const [aiEnabled, setAiEnabled] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [detail, setDetail] = useState<AttackerDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState<string | null>(null);
  const { lastMessage } = useWebSocket();

  const [refresh, setRefresh] = useState(0);
  // Session updates and alerts on the live feed re-trigger the fetch.
  const liveKey =
    lastMessage?.type === "session_update" || lastMessage?.type === "alert" ? lastMessage.timestamp : null;

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await intelligenceApi.summary();
        if (cancelled) return;
        setSummary(res.summary);
        setAiEnabled(res.ai_enabled);
        setError(null);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load intelligence");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [refresh, liveKey]);

  useEffect(() => {
    const interval = setInterval(() => setRefresh((r) => r + 1), 20000);
    return () => clearInterval(interval);
  }, []);

  const openAttacker = async (ip: string) => {
    setDetailLoading(ip);
    try {
      setDetail(await intelligenceApi.attacker(ip));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load attacker");
    } finally {
      setDetailLoading(null);
    }
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      await intelligenceApi.downloadStix();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed");
    } finally {
      setExporting(false);
    }
  };

  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Attacker Intelligence"
        subtitle="Behavioral profiling, fingerprint clustering and MITRE ATT&CK coverage"
        actions={
          <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
            <span
              title={aiEnabled ? "Session narratives are written by Gemini" : "Set GEMINI_API_KEY for AI narratives"}
              style={{
                fontSize: "11px",
                padding: "4px 10px",
                borderRadius: "6px",
                border: "1px solid var(--border-subtle)",
                color: aiEnabled ? "#a78bfa" : "var(--text-muted)",
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <Brain size={12} /> {aiEnabled ? "AI summaries on" : "Heuristic summaries"}
            </span>
            <button onClick={handleExport} disabled={exporting} className="btn btn-secondary" style={{ padding: "6px 12px", fontSize: "12px" }}>
              <Download size={13} />
              {exporting ? "Exporting…" : "Export STIX 2.1"}
            </button>
          </div>
        }
      />

      {error && (
        <div
          role="alert"
          style={{
            background: "rgba(239,68,68,0.1)",
            border: "1px solid rgba(239,68,68,0.3)",
            color: "#f87171",
            borderRadius: "8px",
            padding: "10px 14px",
            fontSize: "13px",
            marginBottom: "16px",
          }}
        >
          {error}
        </div>
      )}

      {loading ? (
        <div style={{ textAlign: "center", padding: "60px", color: "var(--text-muted)" }}>Loading…</div>
      ) : !summary || summary.total_sessions === 0 ? (
        <EmptyState
          icon={<Activity size={40} />}
          title="Waiting for intelligence data"
          description="Profiles are built from attacker sessions. Keep your honeypots active — try `ssh root@localhost -p 2222` to generate your first session."
        />
      ) : (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(5, minmax(0, 1fr))", gap: "14px", marginBottom: "20px" }}>
            <StatCard label="Unique attackers" value={summary.unique_attackers} icon={<Users size={16} />} />
            <StatCard label="Sessions" value={summary.total_sessions} sub={`${summary.active_sessions} active`} icon={<Activity size={16} />} />
            <StatCard label="Events" value={summary.total_events} icon={<Network size={16} />} />
            <StatCard label="Actor clusters" value={summary.clusters.length} color="#a78bfa" icon={<Fingerprint size={16} />} />
            <StatCard label="Open alerts" value={summary.open_alerts} color="#f87171" icon={<Target size={16} />} />
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "16px" }}>
            <div className="card" style={{ padding: "20px" }}>
              <div style={sectionTitle}>
                <Brain size={14} color="#a78bfa" /> Attacker sophistication
              </div>
              <Bars items={summary.sophistication} colorFor={(l) => SOPH_COLORS[l] || "#60a5fa"} />
            </div>

            <div className="card" style={{ padding: "20px" }}>
              <div style={sectionTitle}>
                <Target size={14} color="#f87171" /> MITRE ATT&CK techniques
              </div>
              {summary.techniques.length === 0 ? (
                <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>No techniques observed yet</div>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <thead>
                    <tr>
                      <th style={th}>Technique</th>
                      <th style={th}>Tactic</th>
                      <th style={{ ...th, textAlign: "right" }}>Events</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.techniques.slice(0, 10).map((t) => (
                      <tr key={t.technique}>
                        <td style={td}>
                          <a
                            href={mitreUrl(t.technique)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-mono"
                            style={{ color: "var(--text-accent)", display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            {t.technique} <ExternalLink size={10} />
                          </a>
                        </td>
                        <td style={td}>{t.tactic}</td>
                        <td style={{ ...td, textAlign: "right" }} className="font-mono">{t.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>

          <div className="card" style={{ padding: "20px", marginBottom: "16px" }}>
            <div style={sectionTitle}>
              <Users size={14} color="#60a5fa" /> Top attackers
              <span style={{ fontWeight: 400, fontSize: "11px", color: "var(--text-muted)" }}>click a row for graph relationships</span>
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr>
                  <th style={th}>IP</th>
                  <th style={th}>Classification</th>
                  <th style={th}>Origin</th>
                  <th style={{ ...th, textAlign: "right" }}>Sessions</th>
                  <th style={{ ...th, textAlign: "right" }}>Events</th>
                  <th style={{ ...th, textAlign: "right" }}>Honeypots</th>
                  <th style={{ ...th, textAlign: "right" }}>Max score</th>
                  <th style={th}>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {summary.top_attackers.map((a) => (
                  <tr key={a.ip} onClick={() => openAttacker(a.ip)} style={{ cursor: "pointer" }}>
                    <td style={{ ...td, color: "var(--text-primary)" }} className="font-mono">
                      {detailLoading === a.ip ? "…" : a.ip}
                    </td>
                    <td style={{ ...td, color: SOPH_COLORS[a.sophistication] || "var(--text-secondary)" }}>
                      {(a.sophistication || "unclassified").replace(/_/g, " ")}
                    </td>
                    <td style={td}>{[a.country, a.asn_org].filter(Boolean).join(" · ") || "—"}</td>
                    <td style={{ ...td, textAlign: "right" }} className="font-mono">{a.sessions}</td>
                    <td style={{ ...td, textAlign: "right" }} className="font-mono">{a.events}</td>
                    <td style={{ ...td, textAlign: "right" }} className="font-mono">{a.honeypots}</td>
                    <td style={{ ...td, textAlign: "right", color: scoreColor(a.max_threat_score), fontWeight: 600 }} className="font-mono">
                      {a.max_threat_score}
                    </td>
                    <td style={td}><TimeAgo date={a.last_seen} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "16px" }}>
            <div className="card" style={{ padding: "20px" }}>
              <div style={sectionTitle}>
                <Fingerprint size={14} color="#a78bfa" /> Fingerprint clusters
              </div>
              {summary.clusters.length === 0 ? (
                <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                  No repeated behavior yet. A cluster forms when two sessions share an identical behavioral fingerprint.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                  {summary.clusters.map((c) => (
                    <div key={c.fingerprint} style={{ fontSize: "12px" }}>
                      <div className="font-mono" style={{ color: "var(--text-primary)" }}>{c.fingerprint.slice(0, 16)}…</div>
                      <div style={{ color: "var(--text-muted)" }}>
                        {c.sessions} sessions · {c.ips.length} IP{c.ips.length === 1 ? "" : "s"} · {c.sophistication.replace(/_/g, " ")}
                      </div>
                      <div className="font-mono" style={{ color: "var(--text-secondary)", fontSize: "11px", wordBreak: "break-all" }}>
                        {c.ips.slice(0, 5).join(", ")}
                        {c.ips.length > 5 ? ` +${c.ips.length - 5}` : ""}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="card" style={{ padding: "20px" }}>
              <div style={sectionTitle}>Most-tried credentials</div>
              {summary.top_credentials.length === 0 ? (
                <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>No login attempts yet</div>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <tbody>
                    {summary.top_credentials.map((c, i) => (
                      <tr key={i}>
                        <td style={td} className="font-mono">{c.username || "∅"}</td>
                        <td style={td} className="font-mono">{c.password || "∅"}</td>
                        <td style={{ ...td, textAlign: "right" }} className="font-mono">{c.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div className="card" style={{ padding: "20px" }}>
              <div style={sectionTitle}>Most-run commands</div>
              {summary.top_commands.length === 0 ? (
                <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>No shell commands yet</div>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <tbody>
                    {summary.top_commands.map((c) => (
                      <tr key={c.label}>
                        <td style={{ ...td, wordBreak: "break-all" }} className="font-mono">{c.label}</td>
                        <td style={{ ...td, textAlign: "right" }} className="font-mono">{c.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}

      {detail && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.6)",
            zIndex: 100,
            display: "flex",
            justifyContent: "flex-end",
          }}
          onClick={(e) => e.target === e.currentTarget && setDetail(null)}
        >
          <div
            style={{
              width: "440px",
              maxWidth: "100%",
              height: "100%",
              overflowY: "auto",
              background: "var(--bg-surface)",
              borderLeft: "1px solid var(--border-subtle)",
              padding: "24px",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "18px" }}>
              <div>
                <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                  Attacker
                </div>
                <div className="font-mono" style={{ fontSize: "18px", color: "var(--text-primary)" }}>{detail.ip}</div>
              </div>
              <button onClick={() => setDetail(null)} className="btn btn-secondary" style={{ padding: "6px" }} aria-label="Close">
                <X size={14} />
              </button>
            </div>

            <div style={sectionTitle}>Same fingerprint (likely same actor)</div>
            <div className="font-mono" style={{ fontSize: "12px", color: "var(--text-secondary)", marginBottom: "18px", wordBreak: "break-all" }}>
              {detail.related_by_fingerprint.length ? detail.related_by_fingerprint.join(", ") : "None"}
            </div>

            <div style={sectionTitle}>Hit the same honeypots</div>
            <div className="font-mono" style={{ fontSize: "12px", color: "var(--text-secondary)", marginBottom: "18px", wordBreak: "break-all" }}>
              {detail.related_by_target.length ? detail.related_by_target.join(", ") : "None"}
            </div>

            <div style={sectionTitle}>Sessions ({detail.sessions.length})</div>
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              {detail.sessions.map((s) => (
                <div key={s.id} className="card" style={{ padding: "12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", marginBottom: "4px" }}>
                    <span style={{ color: "var(--text-primary)" }}>
                      {s.protocol.toUpperCase()} · {s.event_count} events
                    </span>
                    <span style={{ color: scoreColor(s.threat_score), fontWeight: 600 }} className="font-mono">
                      {s.threat_score}
                    </span>
                  </div>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)", marginBottom: "6px" }}>
                    {s.status} · started <TimeAgo date={s.started_at} />
                  </div>
                  {s.behavioral_summary && (
                    <div style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: 1.5 }}>{s.behavioral_summary}</div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
