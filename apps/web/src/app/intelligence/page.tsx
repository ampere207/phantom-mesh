"use client";

import { Activity, Fingerprint, Target, Brain } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/ui";

export default function IntelligencePage() {
  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Attacker Intelligence"
        subtitle="Behavioral profiling and TTP fingerprinting"
      />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "16px", marginBottom: "24px" }}>
        <div className="card" style={{ padding: "24px" }}>
          <Fingerprint size={24} color="#a78bfa" style={{ marginBottom: "12px" }} />
          <div style={{ fontSize: "14px", fontWeight: 600, color: "var(--text-primary)", marginBottom: "4px" }}>
            Attacker Clusters
          </div>
          <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
            0 unique actors identified
          </div>
        </div>
        <div className="card" style={{ padding: "24px" }}>
          <Target size={24} color="#f87171" style={{ marginBottom: "12px" }} />
          <div style={{ fontSize: "14px", fontWeight: 600, color: "var(--text-primary)", marginBottom: "4px" }}>
            Top TTPs
          </div>
          <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
            MITRE ATT&CK coverage
          </div>
        </div>
        <div className="card" style={{ padding: "24px" }}>
          <Brain size={24} color="#60a5fa" style={{ marginBottom: "12px" }} />
          <div style={{ fontSize: "14px", fontWeight: 600, color: "var(--text-primary)", marginBottom: "4px" }}>
            Threat Vectors
          </div>
          <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
            Common attack pathways
          </div>
        </div>
      </div>

      <EmptyState
        icon={<Activity size={40} />}
        title="Waiting for intelligence data"
        description="The intelligence engine builds profiles based on accumulated session data. Keep your honeypots active to gather more TTPs."
      />
    </div>
  );
}
