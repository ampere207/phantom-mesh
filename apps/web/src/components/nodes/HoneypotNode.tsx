"use client";

import { Handle, Position } from "reactflow";
import { Shield, Wifi } from "lucide-react";

interface HoneypotNodeData {
  label: string;
  status: string;
  metadata: {
    type?: string;
    protocol?: string;
    port?: number;
    interaction_count?: number;
    mutating?: boolean;
    sophistication?: string;
    fingerprint?: string;
    threat_score?: number;
  };
}

export function HoneypotNode({ data }: { data: HoneypotNodeData }) {
  const isActive = data.status === "active";
  const statusColor = isActive ? "#22c55e" : data.status === "error" ? "#ef4444" : "#6b7280";

  return (
    <div
      style={{
        background: "var(--bg-card)",
        border: `1px solid ${isActive ? "rgba(59,130,246,0.4)" : "rgba(255,255,255,0.08)"}`,
        borderRadius: "12px",
        padding: "14px 18px",
        minWidth: "180px",
        boxShadow: isActive ? "0 0 20px rgba(59,130,246,0.15)" : "none",
        fontFamily: "Inter, sans-serif",
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: "#3b82f6", border: "none" }} />

      <div style={{ display: "flex", alignItems: "flex-start", gap: "10px" }}>
        <div
          style={{
            width: "34px",
            height: "34px",
            background: data.metadata.mutating ? "rgba(167,139,250,0.12)" : "rgba(59,130,246,0.12)",
            border: `1px solid ${data.metadata.mutating ? "rgba(167,139,250,0.25)" : "rgba(59,130,246,0.25)"}`,
            borderRadius: "8px",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            flexShrink: 0,
            ...(data.metadata.mutating ? { animation: "spin 4s linear infinite" } : {}),
          }}
        >
          <Shield size={16} color={data.metadata.mutating ? "#a78bfa" : "#60a5fa"} />
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div
            style={{
              fontSize: "12px",
              fontWeight: 700,
              color: "#e2e8f0",
              marginBottom: "2px",
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
            }}
          >
            {data.label}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "5px" }}>
            <span
              style={{
                width: "5px",
                height: "5px",
                borderRadius: "50%",
                background: data.metadata.mutating ? "#a78bfa" : statusColor,
                display: "inline-block",
                ...(isActive ? { animation: "pulse-green 2s infinite" } : {}),
              }}
            />
            <span style={{ fontSize: "10px", color: data.metadata.mutating ? "#a78bfa" : "#94a3b8", textTransform: "uppercase", letterSpacing: "0.06em", fontWeight: data.metadata.mutating ? 700 : 400 }}>
              {data.metadata.mutating ? "mutating" : data.status}
            </span>
          </div>
        </div>
      </div>

      {/* Metadata */}
      <div
        style={{
          marginTop: "10px",
          paddingTop: "10px",
          borderTop: "1px solid rgba(255,255,255,0.06)",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "4px",
        }}
      >
        <div>
          <div style={{ fontSize: "9px", color: "#4b5563", textTransform: "uppercase", letterSpacing: "0.08em" }}>Protocol</div>
          <div style={{ fontSize: "11px", fontFamily: "JetBrains Mono, monospace", color: "#a78bfa" }}>
            {data.metadata.protocol?.toUpperCase() || "—"}
          </div>
        </div>
        <div>
          <div style={{ fontSize: "9px", color: "#4b5563", textTransform: "uppercase", letterSpacing: "0.08em" }}>Port</div>
          <div style={{ fontSize: "11px", fontFamily: "JetBrains Mono, monospace", color: "#94a3b8" }}>
            :{data.metadata.port || "—"}
          </div>
        </div>
        <div style={{ gridColumn: "1 / -1" }}>
          <div style={{ fontSize: "9px", color: "#4b5563", textTransform: "uppercase", letterSpacing: "0.08em" }}>Interactions</div>
          <div style={{ fontSize: "13px", fontWeight: 700, color: "#60a5fa" }}>
            {(data.metadata.interaction_count || 0).toLocaleString()}
          </div>
        </div>
      </div>

      <Handle type="source" position={Position.Bottom} style={{ background: "#3b82f6", border: "none" }} />
      
      <style jsx global>{`
        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
}

export function AttackerNode({ data }: { data: { label: string; status: string; metadata: Record<string, unknown> } }) {
  return (
    <div
      style={{
        background: "rgba(239,68,68,0.08)",
        border: "1px solid rgba(239,68,68,0.3)",
        borderRadius: "12px",
        padding: "12px 16px",
        minWidth: "160px",
        fontFamily: "Inter, sans-serif",
        boxShadow: "0 0 16px rgba(239,68,68,0.12)",
      }}
    >
      <Handle type="source" position={Position.Bottom} style={{ background: "#ef4444", border: "none" }} />

      <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "6px" }}>
        <div
          style={{
            width: "28px",
            height: "28px",
            background: "rgba(239,68,68,0.15)",
            borderRadius: "6px",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <Wifi size={13} color="#f87171" />
        </div>
        <div>
          <div style={{ fontSize: "11px", fontFamily: "JetBrains Mono, monospace", fontWeight: 600, color: "#fca5a5" }}>
            {data.label}
          </div>
          <div style={{ fontSize: "9px", color: "#991b1b", textTransform: "uppercase", letterSpacing: "0.06em" }}>
            Attacker
          </div>
        </div>
      </div>

      {typeof data.metadata.threat_score === "number" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
          <div
            style={{
              padding: "4px 8px",
              background: "rgba(239,68,68,0.1)",
              borderRadius: "4px",
              fontSize: "10px",
              color: "#f87171",
              fontWeight: 600,
              display: "flex",
              justifyContent: "space-between"
            }}
          >
            <span>Score</span>
            <span>{String(data.metadata.threat_score || 0)}</span>
          </div>
          {!!data.metadata.sophistication && (
            <div style={{ fontSize: "9px", color: "#ef4444", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.04em" }}>
              {String(data.metadata.sophistication)}
            </div>
          )}
          {!!data.metadata.fingerprint && (
             <div style={{ fontSize: "8px", color: "var(--text-muted)", fontFamily: "JetBrains Mono" }}>
               ID: {String(data.metadata.fingerprint).substring(0, 8)}
             </div>
          )}
        </div>
      )}
    </div>
  );
}

export function InternetNode({ data }: { data: { label: string } }) {
  return (
    <div
      style={{
        background: "rgba(107,114,128,0.1)",
        border: "1px solid rgba(107,114,128,0.25)",
        borderRadius: "12px",
        padding: "10px 20px",
        fontFamily: "Inter, sans-serif",
        textAlign: "center",
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: "#6b7280", border: "none" }} />
      <div style={{ fontSize: "12px", color: "#94a3b8", fontWeight: 600 }}>{data.label}</div>
      <div style={{ fontSize: "10px", color: "#4b5563", textTransform: "uppercase", letterSpacing: "0.08em", marginTop: "2px" }}>
        Gateway
      </div>
      <Handle type="source" position={Position.Bottom} style={{ background: "#6b7280", border: "none" }} />
    </div>
  );
}
