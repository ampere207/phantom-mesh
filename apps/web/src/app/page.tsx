import Link from "next/link";
import { Shield, Network, Terminal, Activity, ChevronRight, Cpu, Eye, Zap } from "lucide-react";

export default function LandingPage() {
  return (
    <div
      style={{
        minHeight: "100vh",
        background: "var(--bg-base)",
        display: "flex",
        flexDirection: "column",
      }}
    >
      {/* Radial gradient backdrop */}
      <div
        style={{
          position: "fixed",
          inset: 0,
          background:
            "radial-gradient(ellipse 80% 50% at 50% -10%, rgba(59,130,246,0.12) 0%, transparent 60%), radial-gradient(ellipse 60% 40% at 80% 60%, rgba(124,58,237,0.08) 0%, transparent 50%)",
          pointerEvents: "none",
          zIndex: 0,
        }}
      />

      {/* Nav */}
      <nav
        className="glass"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "14px 40px",
          borderBottom: "1px solid var(--border-subtle)",
          position: "sticky",
          top: 0,
          zIndex: 10,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <div
            style={{
              width: "32px",
              height: "32px",
              background: "linear-gradient(135deg, #1d4ed8, #7c3aed)",
              borderRadius: "8px",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              boxShadow: "0 0 16px rgba(59,130,246,0.3)",
            }}
          >
            <Cpu size={16} color="white" />
          </div>
          <span
            style={{
              fontSize: "15px",
              fontWeight: 700,
              color: "var(--text-primary)",
              letterSpacing: "0.02em",
            }}
          >
            PhantomMesh
          </span>
          <span
            style={{
              fontSize: "10px",
              background: "rgba(59,130,246,0.12)",
              border: "1px solid rgba(59,130,246,0.2)",
              color: "#60a5fa",
              padding: "2px 7px",
              borderRadius: "4px",
              letterSpacing: "0.06em",
              textTransform: "uppercase",
            }}
          >
            v1.0
          </span>
        </div>

        <div style={{ display: "flex", gap: "8px" }}>
          <Link href="/dashboard" className="btn btn-secondary" style={{ fontSize: "13px" }}>
            Platform
          </Link>
          <Link href="/honeypots" className="btn btn-primary" style={{ fontSize: "13px" }}>
            Deploy Honeypots
          </Link>
        </div>
      </nav>

      {/* Hero */}
      <section
        style={{
          flex: 1,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          padding: "80px 40px",
          textAlign: "center",
          position: "relative",
          zIndex: 1,
        }}
      >
        {/* Tag */}
        <div
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "6px",
            background: "rgba(59,130,246,0.08)",
            border: "1px solid rgba(59,130,246,0.2)",
            color: "#60a5fa",
            padding: "5px 14px",
            borderRadius: "20px",
            fontSize: "12px",
            fontWeight: 500,
            letterSpacing: "0.04em",
            marginBottom: "28px",
          }}
        >
          <span className="status-dot active" style={{ width: "6px", height: "6px" }} />
          Active Deception Infrastructure
        </div>

        <h1
          style={{
            fontSize: "clamp(36px, 6vw, 72px)",
            fontWeight: 800,
            lineHeight: 1.08,
            letterSpacing: "-0.03em",
            color: "var(--text-primary)",
            maxWidth: "900px",
            marginBottom: "24px",
          }}
        >
          Deceive.{" "}
          <span
            style={{
              background: "linear-gradient(135deg, #3b82f6, #8b5cf6)",
              WebkitBackgroundClip: "text",
              WebkitTextFillColor: "transparent",
            }}
          >
            Detect.
          </span>{" "}
          Dominate.
        </h1>

        <p
          style={{
            fontSize: "17px",
            color: "var(--text-secondary)",
            maxWidth: "600px",
            lineHeight: 1.7,
            marginBottom: "40px",
          }}
        >
          PhantomMesh is an adaptive deception infrastructure platform that deploys believable
          honeypots, fingerprints attacker TTPs, and dynamically mutates your attack surface to
          generate actionable threat intelligence.
        </p>

        <div style={{ display: "flex", gap: "12px", flexWrap: "wrap", justifyContent: "center" }}>
          <Link
            href="/dashboard"
            className="btn btn-primary"
            style={{ padding: "12px 28px", fontSize: "14px", gap: "8px" }}
          >
            Open Platform
            <ChevronRight size={16} />
          </Link>
          <Link
            href="/topology"
            className="btn btn-secondary"
            style={{ padding: "12px 28px", fontSize: "14px" }}
          >
            View Infrastructure
          </Link>
        </div>

        {/* Stats row */}
        <div
          style={{
            display: "flex",
            gap: "48px",
            marginTop: "64px",
            flexWrap: "wrap",
            justifyContent: "center",
          }}
        >
          {[
            { value: "4+", label: "Honeypot Templates" },
            { value: "Real-time", label: "Telemetry Pipeline" },
            { value: "MITRE ATT&CK", label: "TTP Mapping" },
            { value: "Neo4j", label: "Behavioral Graph" },
          ].map(({ value, label }) => (
            <div key={label} style={{ textAlign: "center" }}>
              <div
                style={{
                  fontSize: "22px",
                  fontWeight: 700,
                  color: "var(--text-primary)",
                  marginBottom: "4px",
                }}
              >
                {value}
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>{label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Features */}
      <section
        style={{
          padding: "80px 40px",
          maxWidth: "1100px",
          margin: "0 auto",
          width: "100%",
          position: "relative",
          zIndex: 1,
        }}
      >
        <div
          style={{
            textAlign: "center",
            marginBottom: "48px",
          }}
        >
          <h2
            style={{
              fontSize: "28px",
              fontWeight: 700,
              color: "var(--text-primary)",
              marginBottom: "12px",
            }}
          >
            Infrastructure-Native Deception
          </h2>
          <p style={{ fontSize: "14px", color: "var(--text-secondary)" }}>
            Purpose-built deception systems, not honeypot wrappers.
          </p>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
            gap: "16px",
          }}
        >
          {FEATURES.map(({ icon: Icon, title, desc, color }) => (
            <div
              key={title}
              className="card"
              style={{ padding: "28px 24px" }}
            >
              <div
                style={{
                  width: "40px",
                  height: "40px",
                  borderRadius: "10px",
                  background: `${color}15`,
                  border: `1px solid ${color}25`,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  marginBottom: "16px",
                }}
              >
                <Icon size={18} color={color} />
              </div>
              <div
                style={{
                  fontSize: "15px",
                  fontWeight: 600,
                  color: "var(--text-primary)",
                  marginBottom: "8px",
                }}
              >
                {title}
              </div>
              <div style={{ fontSize: "13px", color: "var(--text-secondary)", lineHeight: 1.6 }}>
                {desc}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Footer */}
      <footer
        style={{
          padding: "24px 40px",
          borderTop: "1px solid var(--border-subtle)",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontSize: "12px",
          color: "var(--text-muted)",
          position: "relative",
          zIndex: 1,
        }}
      >
        <span>PhantomMesh — Adaptive Cyber Deception Platform</span>
        <span>Phase 1 — Infrastructure Foundation</span>
      </footer>
    </div>
  );
}

const FEATURES = [
  {
    icon: Shield,
    title: "Deception Orchestration",
    desc: "Deploy Cowrie SSH, OpenCanary multi-protocol, and custom deceptive services with one click. Full Docker lifecycle management.",
    color: "#3b82f6",
  },
  {
    icon: Eye,
    title: "Live Attacker Telemetry",
    desc: "Normalized event pipeline ingests raw honeypot events, maps MITRE ATT&CK techniques, and streams to your browser in real-time.",
    color: "#8b5cf6",
  },
  {
    icon: Network,
    title: "Behavioral Graph Engine",
    desc: "Neo4j-backed attacker behavior graph tracks IP relationships, lateral movement patterns, and session histories.",
    color: "#06b6d4",
  },
  {
    icon: Terminal,
    title: "xterm.js Session Replay",
    desc: "Watch attacker interactions live or replay complete SSH sessions in a real terminal. Every command captured.",
    color: "#22c55e",
  },
  {
    icon: Activity,
    title: "TTP Fingerprinting",
    desc: "Automatic MITRE ATT&CK tactic and technique mapping for every event. Build attacker profiles over time.",
    color: "#f97316",
  },
  {
    icon: Zap,
    title: "Adaptive Infrastructure",
    desc: "Surface mutation engine dynamically reconfigures deceptive services based on attacker behavior patterns.",
    color: "#eab308",
  },
];
