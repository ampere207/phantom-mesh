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
            background: "rgba(59,130,246,0.12)",
            border: "1px solid rgba(59,130,246,0.25)",
            borderRadius: "8px",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            flexShrink: 0,
          }}
        >
          <Shield size={16} color="#60a5fa" />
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
                background: statusColor,
                display: "inline-block",
                ...(isActive ? { animation: "pulse-green 2s infinite" } : {}),
              }}
            />
            <span style={{ fontSize: "10px", color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.06em" }}>
              {data.status}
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
        <div
          style={{
            padding: "4px 8px",
            background: "rgba(239,68,68,0.1)",
            borderRadius: "4px",
            fontSize: "10px",
            color: "#f87171",
            fontWeight: 600,
          }}
        >
          Threat Score: {data.metadata.threat_score as number}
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
