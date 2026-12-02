"use client";

import { useEffect, useState } from "react";
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  Node,
  Edge,
  BackgroundVariant,
  MarkerType,
  useNodesState,
  useEdgesState,
} from "reactflow";
import "reactflow/dist/style.css";
import { Network, RefreshCw, Wifi } from "lucide-react";
import { topologyApi, TopologyNode, TopologyEdge } from "@/lib/api";
import { useWebSocket } from "@/hooks/useWebSocket";
import { PageHeader } from "@/components/ui";
import { HoneypotNode } from "@/components/nodes/HoneypotNode";
import { AttackerNode } from "@/components/nodes/AttackerNode";
import { InternetNode } from "@/components/nodes/InternetNode";

const NODE_TYPES = {
  honeypot: HoneypotNode,
  attacker: AttackerNode,
  internet: InternetNode,
};

function toReactFlowNode(n: TopologyNode): Node {
  return {
    id: n.id,
    type: n.type === "honeypot" ? "honeypot" : n.type === "attacker" ? "attacker" : "internet",
    position: n.position,
    data: {
      label: n.label,
      status: n.status,
      mutating: n.status === "mutating" || n.metadata?.mutating === true,
      metadata: n.metadata,
    },
  };
}

function toReactFlowEdge(e: TopologyEdge): Edge {
  const isAttack = e.type === "attack";
  return {
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label || undefined,
    animated: isAttack,
    style: {
      stroke: isAttack ? "rgba(239,68,68,0.5)" : "rgba(59,130,246,0.3)",
      strokeWidth: isAttack ? 2 : 1,
    },
    markerEnd: isAttack
      ? { type: MarkerType.ArrowClosed, color: "rgba(239,68,68,0.5)" }
      : undefined,
    labelStyle: { fontSize: 10, fill: "rgba(148,163,184,0.8)", fontFamily: "JetBrains Mono" },
    labelBgStyle: { fill: "rgba(13,18,32,0.8)", fillOpacity: 0.8 },
  };
}

export default function TopologyPage() {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [loading, setLoading] = useState(true);
  const [nodeCount, setNodeCount] = useState(0);
  const [edgeCount, setEdgeCount] = useState(0);

  const { isConnected, lastMessage } = useWebSocket();

  const [refresh, setRefresh] = useState(0);
  // Session and status updates on the live feed re-trigger the fetch.
  const liveKey =
    lastMessage?.type === "session_update" || lastMessage?.type === "status_update"
      ? lastMessage.timestamp
      : null;

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const graph = await topologyApi.getGraph();
        if (cancelled) return;
        setNodes(graph.nodes.map(toReactFlowNode));
        setEdges(graph.edges.map(toReactFlowEdge));
        setNodeCount(graph.nodes.length);
        setEdgeCount(graph.edges.length);
      } catch (err) {
        console.error("topology fetch error:", err);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [refresh, liveKey, setNodes, setEdges]);

  useEffect(() => {
    const interval = setInterval(() => setRefresh((r) => r + 1), 10000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div style={{ height: "100vh", display: "flex", flexDirection: "column" }}>
      {/* Header */}
      <div
        style={{
          padding: "20px 28px",
          borderBottom: "1px solid var(--border-subtle)",
          background: "var(--bg-surface)",
          flexShrink: 0,
        }}
      >
        <PageHeader
          title="Mesh Topology"
          subtitle="Live deception infrastructure visualization"
          actions={
            <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
              {/* Stats */}
              <div
                style={{
                  display: "flex",
                  gap: "16px",
                  fontSize: "12px",
                  color: "var(--text-muted)",
                }}
              >
                <span>
                  <span style={{ fontWeight: 700, color: "var(--text-secondary)" }}>{nodeCount}</span>{" "}
                  nodes
                </span>
                <span>
                  <span style={{ fontWeight: 700, color: "var(--text-secondary)" }}>{edgeCount}</span>{" "}
                  connections
                </span>
              </div>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "5px",
                  fontSize: "12px",
                  color: isConnected ? "#4ade80" : "#f87171",
                }}
              >
                <Wifi size={12} />
                {isConnected ? "Live" : "Offline"}
              </div>
              <button
                onClick={() => setRefresh((r) => r + 1)}
                className="btn btn-secondary"
                style={{ padding: "6px 12px" }}
              >
                <RefreshCw size={13} />
                Refresh
              </button>
            </div>
          }
        />
      </div>

      {/* React Flow canvas */}
      <div style={{ flex: 1, position: "relative" }}>
        {loading ? (
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              height: "100%",
              gap: "12px",
              color: "var(--text-muted)",
            }}
          >
            <Network size={32} style={{ opacity: 0.3 }} />
            <span style={{ fontSize: "13px" }}>Building topology graph…</span>
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={NODE_TYPES}
            fitView
            fitViewOptions={{ padding: 0.3 }}
            minZoom={0.3}
            maxZoom={2}
            defaultEdgeOptions={{ type: "smoothstep" }}
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={24}
              size={1}
              color="rgba(255,255,255,0.04)"
            />
            <Controls showInteractive={false} />
            <MiniMap
              style={{
                background: "var(--bg-card)",
                border: "1px solid var(--border-default)",
                borderRadius: "8px",
              }}
              nodeColor={(node) => {
                if (node.type === "attacker") return "#ef4444";
                if (node.type === "honeypot") return "#3b82f6";
                return "#6b7280";
              }}
              maskColor="rgba(0,0,0,0.6)"
            />
          </ReactFlow>
        )}
      </div>

      {/* Legend */}
      <div
        style={{
          padding: "10px 24px",
          borderTop: "1px solid var(--border-subtle)",
          background: "var(--bg-surface)",
          display: "flex",
          gap: "24px",
          fontSize: "11px",
          color: "var(--text-muted)",
          flexShrink: 0,
        }}
      >
        {[
          { color: "#3b82f6", label: "Honeypot" },
          { color: "#ef4444", label: "Attacker" },
          { color: "#6b7280", label: "Internet" },
          { color: "rgba(239,68,68,0.5)", label: "Active Attack", dashed: false, animated: true },
          { color: "rgba(59,130,246,0.3)", label: "Connection" },
        ].map(({ color, label }) => (
          <div key={label} style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <div
              style={{
                width: "24px",
                height: "2px",
                background: color,
                borderRadius: "1px",
              }}
            />
            <span>{label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
