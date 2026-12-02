"use client";

import { useEffect, useState, useCallback } from "react";
import { Shield, Plus, Square, RotateCw, Trash2, ChevronRight, X, Check, Shuffle, AlertCircle } from "lucide-react";
import {
  honeypotApi,
  templateApi,
  Honeypot,
  DeceptionTemplate,
  DeployRequest,
} from "@/lib/api";
import {
  StatusBadge,
  ProtocolBadge,
  TimeAgo,
  PageHeader,
  EmptyState,
} from "@/components/ui";

export default function HoneypotsPage() {
  const [honeypots, setHoneypots] = useState<Honeypot[]>([]);
  const [templates, setTemplates] = useState<DeceptionTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [showDeploy, setShowDeploy] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const [selectedTemplate, setSelectedTemplate] = useState<DeceptionTemplate | null>(null);
  const [deployForm, setDeployForm] = useState({ name: "", port: "" });
  const [actionLoading, setActionLoading] = useState<Record<string, string>>({});
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const showError = (err: unknown) => {
    setErrorMsg(err instanceof Error ? err.message : String(err));
    setTimeout(() => setErrorMsg(null), 6000);
  };
  const isStatic = (hp: Honeypot) => hp.tags?.includes("static");

  const fetchData = useCallback(async () => {
    try {
      const [hp, tmpl] = await Promise.allSettled([
        honeypotApi.list(),
        templateApi.list(),
      ]);
      if (hp.status === "fulfilled") setHoneypots(hp.value.honeypots || []);
      if (tmpl.status === "fulfilled") setTemplates(tmpl.value.templates || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const handleSelectTemplate = (t: DeceptionTemplate) => {
    setSelectedTemplate(t);
    setDeployForm({ name: `${t.name.toLowerCase().replace(/\s+/g, "-")}-01`, port: String(t.default_port) });
  };

  const handleDeploy = async () => {
    if (!selectedTemplate || !deployForm.name) return;
    setDeploying(true);
    try {
      const req: DeployRequest = {
        name: deployForm.name,
        type: selectedTemplate.type,
        protocol: selectedTemplate.protocol,
        // Empty port = let the API pick a free one from the decoy range.
        external_port: deployForm.port ? parseInt(deployForm.port) : 0,
        description: selectedTemplate.description,
        config: selectedTemplate.config,
        tags: selectedTemplate.tags,
      };
      await honeypotApi.deploy(req);
      setShowDeploy(false);
      setSelectedTemplate(null);
      setDeployForm({ name: "", port: "" });
      setSuccessMsg("Honeypot deployed successfully");
      setTimeout(() => setSuccessMsg(null), 3000);
      fetchData();
    } catch (err) {
      showError(err);
    } finally {
      setDeploying(false);
    }
  };

  const handleStop = async (id: string) => {
    setActionLoading((p) => ({ ...p, [id]: "stop" }));
    try {
      await honeypotApi.stop(id);
      fetchData();
    } catch (err) {
      showError(err);
    } finally {
      setActionLoading((p) => { const n = { ...p }; delete n[id]; return n; });
    }
  };

  const handleRestart = async (id: string) => {
    setActionLoading((p) => ({ ...p, [id]: "restart" }));
    try {
      await honeypotApi.restart(id);
      fetchData();
    } catch (err) {
      showError(err);
    } finally {
      setActionLoading((p) => { const n = { ...p }; delete n[id]; return n; });
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm("Remove this honeypot? The container will be stopped and deleted.")) return;
    setActionLoading((p) => ({ ...p, [id]: "delete" }));
    try {
      await honeypotApi.delete(id);
      fetchData();
    } catch (err) {
      showError(err);
    } finally {
      setActionLoading((p) => { const n = { ...p }; delete n[id]; return n; });
    }
  };

  const handleRotate = async (id: string) => {
    if (!confirm("Rotate this honeypot's banners? Its container is recreated with a new hostname/version identity; live attacker connections will drop.")) return;
    setActionLoading((p) => ({ ...p, [id]: "rotate" }));
    try {
      const res = await honeypotApi.rotate(id);
      const changes = Object.entries(res.changes || {}).map(([k, v]) => `${k}=${v}`).join(", ");
      setSuccessMsg(`Banner rotated${changes ? `: ${changes}` : ""}`);
      setTimeout(() => setSuccessMsg(null), 5000);
      fetchData();
    } catch (err) {
      showError(err);
    } finally {
      setActionLoading((p) => { const n = { ...p }; delete n[id]; return n; });
    }
  };

  const typeIcon: Record<string, string> = {
    cowrie: "🐍",
    opencanary: "🐤",
    fake_admin: "🖥️",
    custom_api: "⚡",
  };

  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Honeypot Management"
        subtitle="Deploy and manage deceptive infrastructure services"
        actions={
          <button
            onClick={() => setShowDeploy(true)}
            className="btn btn-primary"
          >
            <Plus size={14} />
            Deploy Honeypot
          </button>
        }
      />

      {/* Success toast */}
      {successMsg && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            background: "rgba(34,197,94,0.1)",
            border: "1px solid rgba(34,197,94,0.25)",
            borderRadius: "8px",
            padding: "10px 16px",
            marginBottom: "20px",
            fontSize: "13px",
            color: "#4ade80",
          }}
        >
          <Check size={14} />
          {successMsg}
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            background: "rgba(239,68,68,0.1)",
            border: "1px solid rgba(239,68,68,0.3)",
            borderRadius: "8px",
            padding: "10px 16px",
            marginBottom: "20px",
            fontSize: "13px",
            color: "#f87171",
          }}
        >
          <AlertCircle size={14} />
          {errorMsg}
        </div>
      )}

      {/* Honeypot list */}
      {loading ? (
        <div style={{ textAlign: "center", padding: "60px", color: "var(--text-muted)" }}>
          Loading…
        </div>
      ) : honeypots.length === 0 ? (
        <EmptyState
          icon={<Shield size={40} />}
          title="No honeypots deployed"
          description="Deploy your first deceptive service to start capturing attacker intelligence."
          action={
            <button onClick={() => setShowDeploy(true)} className="btn btn-primary">
              <Plus size={14} />
              Deploy your first honeypot
            </button>
          }
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          {honeypots.map((hp) => (
            <div
              key={hp.id}
              className="card"
              style={{ padding: "18px 22px", display: "flex", alignItems: "center", gap: "16px" }}
            >
              {/* Type icon */}
              <div
                style={{
                  width: "42px",
                  height: "42px",
                  background: "rgba(59,130,246,0.08)",
                  border: "1px solid rgba(59,130,246,0.15)",
                  borderRadius: "10px",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  fontSize: "20px",
                  flexShrink: 0,
                }}
              >
                {typeIcon[hp.type] || "🛡️"}
              </div>

              {/* Info */}
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "4px" }}>
                  <span style={{ fontSize: "14px", fontWeight: 600, color: "var(--text-primary)" }}>
                    {hp.name}
                  </span>
                  <StatusBadge status={hp.status} />
                  <ProtocolBadge protocol={hp.protocol} />
                </div>
                <div
                  style={{
                    fontSize: "12px",
                    color: "var(--text-muted)",
                    display: "flex",
                    gap: "16px",
                  }}
                >
                  <span className="font-mono">:{hp.external_port}</span>
                  <span>{hp.interaction_count.toLocaleString()} interactions</span>
                  <span>{hp.session_count} sessions</span>
                  {hp.last_interaction && <TimeAgo date={hp.last_interaction} prefix="Last: " />}
                  {hp.deployed_at && <TimeAgo date={hp.deployed_at} prefix="Deployed " />}
                </div>
              </div>

              {/* Tags */}
              {hp.tags?.length > 0 && (
                <div style={{ display: "flex", gap: "4px", flexWrap: "wrap", maxWidth: "200px" }}>
                  {hp.tags.slice(0, 3).map((tag) => (
                    <span
                      key={tag}
                      style={{
                        fontSize: "10px",
                        padding: "2px 7px",
                        background: "rgba(255,255,255,0.04)",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: "4px",
                        color: "var(--text-muted)",
                      }}
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              )}

              {/* Actions */}
              <div style={{ display: "flex", gap: "6px", flexShrink: 0 }}>
                <button
                  onClick={() => handleStop(hp.id)}
                  disabled={hp.status !== "active" || !!actionLoading[hp.id]}
                  className="btn btn-secondary"
                  style={{ padding: "6px 10px" }}
                  title="Stop"
                >
                  <Square size={13} />
                </button>
                <button
                  onClick={() => handleRestart(hp.id)}
                  disabled={!!actionLoading[hp.id]}
                  className="btn btn-secondary"
                  style={{ padding: "6px 10px" }}
                  title="Restart"
                >
                  <RotateCw
                    size={13}
                    style={{
                      animation: actionLoading[hp.id] === "restart" ? "spin 1s linear infinite" : "none",
                    }}
                  />
                </button>
                <button
                  onClick={() => handleRotate(hp.id)}
                  disabled={(hp.status !== "active" && hp.status !== "degraded") || !!actionLoading[hp.id]}
                  className="btn btn-secondary"
                  style={{ padding: "6px 10px" }}
                  title="Rotate banners (new hostname / version identity)"
                >
                  <Shuffle
                    size={13}
                    style={{
                      animation: actionLoading[hp.id] === "rotate" ? "spin 1s linear infinite" : "none",
                    }}
                  />
                </button>
                <button
                  onClick={() => handleDelete(hp.id)}
                  disabled={!!actionLoading[hp.id] || isStatic(hp)}
                  className="btn btn-danger"
                  style={{ padding: "6px 10px" }}
                  title={isStatic(hp) ? "Managed by docker compose — stop or restart instead" : "Delete"}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Deploy Modal */}
      {showDeploy && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.7)",
            backdropFilter: "blur(4px)",
            zIndex: 100,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "20px",
          }}
          onClick={(e) => e.target === e.currentTarget && setShowDeploy(false)}
        >
          <div
            style={{
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-default)",
              borderRadius: "16px",
              width: "100%",
              maxWidth: "680px",
              maxHeight: "90vh",
              overflow: "auto",
            }}
          >
            {/* Modal header */}
            <div
              style={{
                padding: "20px 24px",
                borderBottom: "1px solid var(--border-subtle)",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <div>
                <div style={{ fontSize: "16px", fontWeight: 700, color: "var(--text-primary)" }}>
                  Deploy Deceptive Service
                </div>
                <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "2px" }}>
                  Select a template and configure deployment
                </div>
              </div>
              <button
                onClick={() => setShowDeploy(false)}
                className="btn btn-secondary"
                style={{ padding: "6px" }}
              >
                <X size={16} />
              </button>
            </div>

            <div style={{ padding: "24px" }}>
              {/* Template selection */}
              <div style={{ marginBottom: "24px" }}>
                <div
                  style={{
                    fontSize: "12px",
                    fontWeight: 600,
                    color: "var(--text-muted)",
                    textTransform: "uppercase",
                    letterSpacing: "0.08em",
                    marginBottom: "12px",
                  }}
                >
                  Select Template
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                  {templates.map((t) => (
                    <div
                      key={t.id}
                      onClick={() => handleSelectTemplate(t)}
                      style={{
                        padding: "14px 16px",
                        background:
                          selectedTemplate?.id === t.id
                            ? "rgba(59,130,246,0.1)"
                            : "var(--bg-card)",
                        border: `1px solid ${selectedTemplate?.id === t.id ? "rgba(59,130,246,0.4)" : "var(--border-subtle)"}`,
                        borderRadius: "10px",
                        cursor: "pointer",
                        transition: "all 0.15s",
                      }}
                    >
                      <div
                        style={{
                          fontSize: "13px",
                          fontWeight: 600,
                          color: "var(--text-primary)",
                          marginBottom: "4px",
                          display: "flex",
                          alignItems: "center",
                          gap: "6px",
                        }}
                      >
                        {typeIcon[t.type] || "🛡️"} {t.name}
                        {selectedTemplate?.id === t.id && (
                          <Check size={12} color="#60a5fa" style={{ marginLeft: "auto" }} />
                        )}
                      </div>
                      <div
                        style={{
                          fontSize: "11px",
                          color: "var(--text-muted)",
                          lineHeight: 1.5,
                          marginBottom: "8px",
                        }}
                      >
                        {t.description.substring(0, 80)}…
                      </div>
                      <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                        {t.tags.slice(0, 3).map((tag) => (
                          <span
                            key={tag}
                            style={{
                              fontSize: "10px",
                              padding: "1px 6px",
                              background: "rgba(255,255,255,0.04)",
                              border: "1px solid var(--border-subtle)",
                              borderRadius: "4px",
                              color: "var(--text-muted)",
                            }}
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Configuration */}
              {selectedTemplate && (
                <div>
                  <div
                    style={{
                      fontSize: "12px",
                      fontWeight: 600,
                      color: "var(--text-muted)",
                      textTransform: "uppercase",
                      letterSpacing: "0.08em",
                      marginBottom: "12px",
                    }}
                  >
                    Configuration
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
                    <div>
                      <label
                        style={{
                          display: "block",
                          fontSize: "12px",
                          color: "var(--text-secondary)",
                          marginBottom: "6px",
                        }}
                      >
                        Service Name
                      </label>
                      <input
                        className="input"
                        value={deployForm.name}
                        onChange={(e) => setDeployForm((p) => ({ ...p, name: e.target.value }))}
                        placeholder="my-honeypot-01"
                      />
                    </div>
                    <div>
                      <label
                        style={{
                          display: "block",
                          fontSize: "12px",
                          color: "var(--text-secondary)",
                          marginBottom: "6px",
                        }}
                      >
                        External Port
                      </label>
                      <input
                        className="input font-mono"
                        type="number"
                        value={deployForm.port}
                        onChange={(e) => setDeployForm((p) => ({ ...p, port: e.target.value }))}
                        placeholder="auto"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* Actions */}
              <div
                style={{
                  display: "flex",
                  justifyContent: "flex-end",
                  gap: "8px",
                  marginTop: "24px",
                  paddingTop: "20px",
                  borderTop: "1px solid var(--border-subtle)",
                }}
              >
                <button onClick={() => setShowDeploy(false)} className="btn btn-secondary">
                  Cancel
                </button>
                <button
                  onClick={handleDeploy}
                  disabled={!selectedTemplate || !deployForm.name || deploying}
                  className="btn btn-primary"
                  style={{ minWidth: "140px" }}
                >
                  {deploying ? (
                    <>
                      <RotateCw size={13} style={{ animation: "spin 1s linear infinite" }} />
                      Deploying…
                    </>
                  ) : (
                    <>
                      <ChevronRight size={14} />
                      Deploy Service
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
