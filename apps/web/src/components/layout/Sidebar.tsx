"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { AUTH_CHANGED_EVENT, clearSession, getUser } from "@/lib/auth";
import {
  LayoutDashboard,
  Network,
  Shield,
  Terminal,
  Activity,
  Cpu,
  AlertTriangle,
  ChevronRight,
  LogOut,
} from "lucide-react";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/topology", label: "Mesh Topology", icon: Network },
  { href: "/honeypots", label: "Honeypots", icon: Shield },
  { href: "/sessions", label: "Sessions", icon: Terminal },
];

const SECONDARY_ITEMS = [
  { href: "/alerts", label: "Alerts", icon: AlertTriangle },
  { href: "/intelligence", label: "Intelligence", icon: Activity },
];

export function Sidebar() {
  const pathname = usePathname();
  const [user, setUser] = useState<string | null>(null);

  useEffect(() => {
    const sync = () => setUser(getUser());
    sync();
    window.addEventListener(AUTH_CHANGED_EVENT, sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener(AUTH_CHANGED_EVENT, sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  const handleLogout = () => {
    clearSession();
    window.location.href = "/login";
  };

  return (
    <aside
      style={{
        width: "220px",
        minWidth: "220px",
        height: "100vh",
        background: "var(--bg-surface)",
        borderRight: "1px solid var(--border-subtle)",
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
        position: "relative",
      }}
    >
      {/* Logo */}
      <div
        style={{
          padding: "20px 16px 16px",
          borderBottom: "1px solid var(--border-subtle)",
        }}
      >
        <Link href="/dashboard" style={{ textDecoration: "none" }}>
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
                boxShadow: "0 0 12px rgba(59,130,246,0.3)",
              }}
            >
              <Cpu size={16} color="white" />
            </div>
            <div>
              <div
                style={{
                  fontSize: "13px",
                  fontWeight: 700,
                  color: "var(--text-primary)",
                  letterSpacing: "0.02em",
                }}
              >
                PhantomMesh
              </div>
              <div
                style={{
                  fontSize: "10px",
                  color: "var(--text-muted)",
                  letterSpacing: "0.08em",
                  textTransform: "uppercase",
                }}
              >
                Deception Platform
              </div>
            </div>
          </div>
        </Link>
      </div>

      {/* Primary nav */}
      <nav style={{ flex: 1, padding: "12px 8px", overflowY: "auto" }}>
        <div
          style={{
            fontSize: "10px",
            fontWeight: 600,
            color: "var(--text-muted)",
            letterSpacing: "0.1em",
            textTransform: "uppercase",
            padding: "0 8px",
            marginBottom: "8px",
          }}
        >
          Operations
        </div>

        {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
          const isActive = pathname === href || pathname.startsWith(href + "/");
          return (
            <Link key={href} href={href} className={`sidebar-link ${isActive ? "active" : ""}`}>
              <Icon size={15} />
              <span>{label}</span>
              {isActive && (
                <ChevronRight
                  size={13}
                  style={{ marginLeft: "auto", opacity: 0.5 }}
                />
              )}
            </Link>
          );
        })}

        <div
          style={{
            fontSize: "10px",
            fontWeight: 600,
            color: "var(--text-muted)",
            letterSpacing: "0.1em",
            textTransform: "uppercase",
            padding: "0 8px",
            margin: "16px 0 8px",
          }}
        >
          Intelligence
        </div>

        {SECONDARY_ITEMS.map(({ href, label, icon: Icon }) => {
          const isActive = pathname === href;
          return (
            <Link key={href} href={href} className={`sidebar-link ${isActive ? "active" : ""}`}>
              <Icon size={15} />
              <span>{label}</span>
            </Link>
          );
        })}
      </nav>

      {/* Footer status */}
      <div
        style={{
          padding: "12px 16px",
          borderTop: "1px solid var(--border-subtle)",
          fontSize: "11px",
          color: "var(--text-muted)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "6px", marginBottom: "4px" }}>
          <span className="status-dot active" />
          <span style={{ color: "var(--text-secondary)" }}>Platform Active</span>
        </div>
        <div style={{ color: "var(--text-muted)", fontSize: "10px" }}>
          PhantomMesh v1.1.0
        </div>
        {user && (
          <button
            onClick={handleLogout}
            className="sidebar-link"
            style={{
              marginTop: "10px",
              width: "100%",
              background: "transparent",
              border: "1px solid var(--border-subtle)",
              cursor: "pointer",
              justifyContent: "flex-start",
            }}
            title="Sign out"
          >
            <LogOut size={13} />
            <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>Sign out · {user}</span>
          </button>
        )}
      </div>
    </aside>
  );
}
