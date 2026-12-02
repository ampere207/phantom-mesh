"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, ExternalLink, RotateCw } from "lucide-react";
import { Alert, alertApi } from "@/lib/api";
import { useWebSocket } from "@/hooks/useWebSocket";
import { EmptyState, PageHeader, SeverityBadge, TimeAgo } from "@/components/ui";

type Filter = "open" | "resolved" | "all";

function mitreUrl(technique: string) {
  return `https://attack.mitre.org/techniques/${technique.replace(".", "/")}/`;
}

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [openCount, setOpenCount] = useState(0);
  const [filter, setFilter] = useState<Filter>("open");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [resolving, setResolving] = useState<string | null>(null);
  const { lastMessage } = useWebSocket();

  const [refresh, setRefresh] = useState(0);
  // New alerts arrive over the live feed; their timestamp re-triggers the fetch.
  const liveKey = lastMessage?.type === "alert" ? lastMessage.timestamp : null;

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await alertApi.list(filter);
        if (cancelled) return;
        setAlerts(res.alerts || []);
        setOpenCount(res.open);
        setError(null);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load alerts");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [filter, refresh, liveKey]);

  useEffect(() => {
    const interval = setInterval(() => setRefresh((r) => r + 1), 15000);
    return () => clearInterval(interval);
  }, []);

  const handleResolve = async (id: string) => {
    setResolving(id);
    try {
      await alertApi.resolve(id);
      setRefresh((r) => r + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to resolve alert");
    } finally {
      setResolving(null);
    }
  };

  const filters: { key: Filter; label: string }[] = [
    { key: "open", label: `Open (${openCount})` },
    { key: "resolved", label: "Resolved" },
    { key: "all", label: "All" },
  ];

  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Threat Alerts"
        subtitle="Detections raised from attacker behavior across the deception mesh"
        actions={
          <div style={{ display: "flex", gap: "6px" }}>
            {filters.map((f) => (
              <button
                key={f.key}
                onClick={() => {
                  setLoading(true);
                  setFilter(f.key);
                }}
                className={`btn ${filter === f.key ? "btn-primary" : "btn-secondary"}`}
                style={{ padding: "6px 12px", fontSize: "12px" }}
              >
                {f.label}
              </button>
            ))}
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
      ) : alerts.length === 0 ? (
        <EmptyState
          icon={<AlertTriangle size={40} />}
          title={filter === "open" ? "No open alerts" : "No alerts"}
          description="Alerts are raised for successful logins, malware downloads, critical commands, persistence attempts, brute force, port scans, high-risk attackers and known-actor fingerprints."
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {alerts.map((a) => (
            <div
              key={a.id}
              className="card"
              style={{
                padding: "16px 18px",
                display: "flex",
                gap: "16px",
                alignItems: "flex-start",
                opacity: a.is_resolved ? 0.6 : 1,
              }}
            >
              <div style={{ paddingTop: "2px" }}>
                <SeverityBadge severity={a.severity} size="sm" />
              </div>

              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: "14px", fontWeight: 600, color: "var(--text-primary)", marginBottom: "4px" }}>
                  {a.title}
                </div>
                <div
                  style={{
                    fontSize: "13px",
                    color: "var(--text-secondary)",
                    marginBottom: "8px",
                    wordBreak: "break-word",
                  }}
                >
                  {a.description}
                </div>
                <div style={{ display: "flex", gap: "14px", flexWrap: "wrap", fontSize: "11px", color: "var(--text-muted)" }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
                    <Clock size={11} />
                    <TimeAgo date={a.created_at} />
                  </span>
                  {a.mitre_technique && (
                    <a
                      href={mitreUrl(a.mitre_technique)}
                      target="_blank"
                      rel="noopener noreferrer"
                      style={{ display: "inline-flex", alignItems: "center", gap: "4px", color: "var(--text-accent)" }}
                    >
                      {a.mitre_technique}
                      {a.mitre_tactic ? ` · ${a.mitre_tactic}` : ""}
                      <ExternalLink size={10} />
                    </a>
                  )}
                  {a.is_resolved && a.resolved_at && (
                    <span style={{ display: "inline-flex", alignItems: "center", gap: "4px", color: "#4ade80" }}>
                      <CheckCircle2 size={11} /> resolved <TimeAgo date={a.resolved_at} />
                    </span>
                  )}
                </div>
              </div>

              {!a.is_resolved && (
                <button
                  onClick={() => handleResolve(a.id)}
                  disabled={resolving === a.id}
                  className="btn btn-secondary"
                  style={{ padding: "6px 12px", fontSize: "12px", flexShrink: 0 }}
                >
                  {resolving === a.id ? (
                    <RotateCw size={12} style={{ animation: "spin 1s linear infinite" }} />
                  ) : (
                    <CheckCircle2 size={12} />
                  )}
                  Resolve
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
