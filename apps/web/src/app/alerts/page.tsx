"use client";

import { AlertTriangle, Shield, Clock, ExternalLink } from "lucide-react";
import { PageHeader, EmptyState, SeverityBadge, StatusBadge } from "@/components/ui";

export default function AlertsPage() {
  return (
    <div style={{ padding: "28px 32px", minHeight: "100vh" }}>
      <PageHeader
        title="Threat Alerts"
        subtitle="Intelligent detection of attacker behavior patterns"
      />

      <EmptyState
        icon={<AlertTriangle size={40} />}
        title="No alerts detected"
        description="Your deception infrastructure is monitoring for suspicious patterns. Alerts will appear here when attacker TTPs are identified."
      />
    </div>
  );
}
