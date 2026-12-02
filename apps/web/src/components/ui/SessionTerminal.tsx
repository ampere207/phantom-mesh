"use client";

import { useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { WebLinksAddon } from "@xterm/addon-web-links";
import "@xterm/xterm/css/xterm.css";
import { TelemetryEvent } from "@/lib/api";

interface SessionTerminalProps {
  events: TelemetryEvent[];
  loading?: boolean;
}

export default function SessionTerminal({ events, loading }: SessionTerminalProps) {
  const terminalRef = useRef<HTMLDivElement>(null);
  const xtermRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);

  useEffect(() => {
    if (!terminalRef.current) return;

    // Initialize xterm.js
    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: "'JetBrains Mono', monospace",
      theme: {
        background: "#020408",
        foreground: "#e2e8f0",
        cursor: "#3b82f6",
        selectionBackground: "rgba(59, 130, 246, 0.3)",
        black: "#000000",
        red: "#ef4444",
        green: "#22c55e",
        yellow: "#eab308",
        blue: "#3b82f6",
        magenta: "#a78bfa",
        cyan: "#06b6d4",
        white: "#e2e8f0",
      },
      allowProposedApi: true,
    });

    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(new WebLinksAddon());

    term.open(terminalRef.current);
    fitAddon.fit();

    xtermRef.current = term;
    fitAddonRef.current = fitAddon;

    term.writeln("\x1b[1;34m[PhantomMesh]\x1b[0m Session replay initialized.");
    term.writeln("\x1b[2mWaiting for telemetry streams...\x1b[0m");

    const handleResize = () => fitAddon.fit();
    window.addEventListener("resize", handleResize);

    return () => {
      window.removeEventListener("resize", handleResize);
      term.dispose();
    };
  }, []);

  // Update terminal content when events change
  useEffect(() => {
    const term = xtermRef.current;
    if (!term || loading) return;

    // Clear and re-write if it's a new batch of events (e.g. switching sessions)
    term.reset();
    term.writeln("\x1b[1;34m[PhantomMesh]\x1b[0m Replaying session timeline...");

    if (events.length === 0) {
      term.writeln("\x1b[33mNo command interaction captured for this session.\x1b[0m");
      return;
    }

    // The API returns newest first; a replay reads oldest to newest.
    const ordered = [...events].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );

    ordered.forEach((event) => {
      const ts = new Date(event.timestamp).toLocaleTimeString();
      
      if (event.event_type === "command" || event.command) {
        term.writeln(`\x1b[90m[${ts}]\x1b[0m \x1b[32m$\x1b[0m ${event.command}`);
      } else if (event.event_type === "authentication") {
        const status =
          event.auth_success === true
            ? "\x1b[32mSUCCESS\x1b[0m"
            : event.auth_success === false
              ? "\x1b[31mFAILED\x1b[0m"
              : "\x1b[33mATTEMPT\x1b[0m";
        term.writeln(`\x1b[90m[${ts}]\x1b[0m \x1b[33mAUTH:\x1b[0m user=\x1b[1m${event.username}\x1b[0m pass=\x1b[1m${event.password}\x1b[0m [${status}]`);
      } else if (event.event_type === "http_request") {
        term.writeln(`\x1b[90m[${ts}]\x1b[0m \x1b[36mHTTP:\x1b[0m \x1b[1m${event.http_method}\x1b[0m ${event.http_path}`);
      } else if (event.event_type === "file_download") {
        term.writeln(`\x1b[90m[${ts}]\x1b[0m \x1b[1;31mDOWNLOAD:\x1b[0m ${event.file_path || "unknown file"}`);
      } else if (event.event_type === "port_scan") {
        term.writeln(`\x1b[90m[${ts}]\x1b[0m \x1b[35mSCAN:\x1b[0m port scan from \x1b[1m${event.attacker_ip}\x1b[0m`);
      } else if (event.event_type === "connection") {
        term.writeln(`\x1b[90m[${ts}]\x1b[0m \x1b[34mCONN:\x1b[0m Inbound connection from \x1b[1m${event.attacker_ip}\x1b[0m via \x1b[1m${event.protocol}\x1b[0m`);
      }
    });

    term.scrollToBottom();
  }, [events, loading]);

  return (
    <div
      style={{
        width: "100%",
        height: "400px",
        padding: "12px",
        background: "#020408",
        border: "1px solid var(--border-default)",
        borderRadius: "12px",
        overflow: "hidden",
      }}
    >
      <div ref={terminalRef} style={{ width: "100%", height: "100%" }} />
    </div>
  );
}
