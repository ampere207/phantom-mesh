import { Honeypot, Session, TelemetryEvent } from "@/lib/api";
import { formatDistanceToNow } from "date-fns";

// ── Severity Badge ────────────────────────────────────────────────────────────

interface SeverityBadgeProps {
  severity: TelemetryEvent["severity"];
  size?: "sm" | "md";
}
export function SeverityBadge({ severity, size = "md" }: SeverityBadgeProps) {
  const padding = size === "sm" ? "2px 7px" : "3px 9px";
  return (
    <span
      className={`badge-${severity}`}
      style={{
        padding,
        borderRadius: "4px",
        fontSize: "11px",
        fontWeight: 600,
        letterSpacing: "0.04em",
        textTransform: "uppercase",
        display: "inline-block",
      }}
    >
      {severity}
    </span>
  );
}

// ── Status Badge ──────────────────────────────────────────────────────────────

interface StatusBadgeProps {
  status: Honeypot["status"] | Session["status"];
}
export function StatusBadge({ status }: StatusBadgeProps) {
  const colors: Record<string, { bg: string; color: string; border: string }> = {
    active: { bg: "rgba(34,197,94,0.1)", color: "#4ade80", border: "rgba(34,197,94,0.25)" },
    deploying: { bg: "rgba(59,130,246,0.1)", color: "#60a5fa", border: "rgba(59,130,246,0.25)" },
    stopped: { bg: "rgba(75,85,99,0.15)", color: "#6b7280", border: "rgba(75,85,99,0.25)" },
    error: { bg: "rgba(239,68,68,0.1)", color: "#f87171", border: "rgba(239,68,68,0.25)" },
    degraded: { bg: "rgba(234,179,8,0.1)", color: "#facc15", border: "rgba(234,179,8,0.25)" },
    pending: { bg: "rgba(168,85,247,0.1)", color: "#c084fc", border: "rgba(168,85,247,0.25)" },
    closed: { bg: "rgba(75,85,99,0.15)", color: "#6b7280", border: "rgba(75,85,99,0.25)" },
    suspicious: { bg: "rgba(249,115,22,0.1)", color: "#fb923c", border: "rgba(249,115,22,0.25)" },
    mutating: { bg: "rgba(168,85,247,0.1)", color: "#c084fc", border: "rgba(168,85,247,0.25)" },
  };

  const style = colors[status] || colors.stopped;

  return (
    <span
      style={{
        padding: "2px 9px",
        borderRadius: "4px",
        fontSize: "11px",
        fontWeight: 600,
        letterSpacing: "0.04em",
        textTransform: "uppercase",
        display: "inline-flex",
        alignItems: "center",
        gap: "5px",
        background: style.bg,
        color: style.color,
        border: `1px solid ${style.border}`,
      }}
    >
      <span
        style={{
          width: "5px",
          height: "5px",
          borderRadius: "50%",
          background: style.color,
          ...(status === "active" ? { animation: "pulse-green 2s infinite" } : {}),
        }}
      />
      {status}
    </span>
  );
}

// ── Protocol Badge ────────────────────────────────────────────────────────────

interface ProtocolBadgeProps {
  protocol: string;
}
export function ProtocolBadge({ protocol }: ProtocolBadgeProps) {
  const protocolColors: Record<string, string> = {
    ssh: "#a78bfa",
    http: "#60a5fa",
    https: "#34d399",
    ftp: "#fb923c",
    telnet: "#f472b6",
    smtp: "#fbbf24",
    rdp: "#f87171",
  };
  const color = protocolColors[protocol.toLowerCase()] || "#94a3b8";

  return (
    <span
      className="font-mono"
      style={{
        padding: "2px 8px",
        borderRadius: "4px",
        fontSize: "11px",
        fontWeight: 500,
        background: `${color}18`,
        border: `1px solid ${color}30`,
        color,
        letterSpacing: "0.04em",
        textTransform: "uppercase",
      }}
    >
      {protocol}
    </span>
  );
}

// ── Time Ago ──────────────────────────────────────────────────────────────────

interface TimeAgoProps {
  date: string | null;
  prefix?: string;
}
export function TimeAgo({ date, prefix = "" }: TimeAgoProps) {
  if (!date) return <span style={{ color: "var(--text-muted)" }}>—</span>;
  let relative: string;
  try {
    relative = formatDistanceToNow(new Date(date), { addSuffix: true });
  } catch {
    return <span style={{ color: "var(--text-muted)" }}>—</span>;
  }
  return (
    <span style={{ color: "var(--text-secondary)", fontSize: "12px" }}>
      {prefix}
      {relative}
    </span>
  );
}

// ── Stat Card ─────────────────────────────────────────────────────────────────

interface StatCardProps {
  label: string;
  value: string | number;
  sub?: string;
  color?: string;
  icon?: React.ReactNode;
}
export function StatCard({ label, value, sub, color = "var(--text-accent)", icon }: StatCardProps) {
  return (
    <div
      className="card"
      style={{ padding: "20px 24px" }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <div
            style={{
              fontSize: "11px",
              fontWeight: 600,
              color: "var(--text-muted)",
              textTransform: "uppercase",
              letterSpacing: "0.08em",
              marginBottom: "8px",
            }}
          >
            {label}
          </div>
          <div
            style={{
              fontSize: "28px",
              fontWeight: 700,
              color,
              lineHeight: 1,
              marginBottom: "4px",
              fontVariantNumeric: "tabular-nums",
            }}
          >
            {value}
          </div>
          {sub && (
            <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
              {sub}
            </div>
          )}
        </div>
        {icon && (
          <div
            style={{
              color: "var(--text-muted)",
              opacity: 0.6,
            }}
          >
            {icon}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Page Header ───────────────────────────────────────────────────────────────

interface PageHeaderProps {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}
export function PageHeader({ title, subtitle, actions }: PageHeaderProps) {
  return (
    <div
      style={{
        display: "flex",
        justifyContent: "space-between",
        alignItems: "flex-start",
        marginBottom: "24px",
      }}
    >
      <div>
        <h1
          style={{
            fontSize: "20px",
            fontWeight: 700,
            color: "var(--text-primary)",
            margin: 0,
            marginBottom: "4px",
          }}
        >
          {title}
        </h1>
        {subtitle && (
          <p style={{ fontSize: "13px", color: "var(--text-muted)", margin: 0 }}>{subtitle}</p>
        )}
      </div>
      {actions && <div style={{ display: "flex", gap: "8px" }}>{actions}</div>}
    </div>
  );
}

// ── Empty State ───────────────────────────────────────────────────────────────

interface EmptyStateProps {
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}
export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: "64px 32px",
        textAlign: "center",
        color: "var(--text-muted)",
      }}
    >
      <div style={{ marginBottom: "16px", opacity: 0.4 }}>{icon}</div>
      <div style={{ fontSize: "15px", fontWeight: 600, color: "var(--text-secondary)", marginBottom: "8px" }}>
        {title}
      </div>
      <div style={{ fontSize: "13px", maxWidth: "320px", lineHeight: 1.6, marginBottom: "20px" }}>
        {description}
      </div>
      {action}
    </div>
  );
}
