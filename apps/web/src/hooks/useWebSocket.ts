"use client";

import { useEffect, useRef, useState } from "react";
import { getToken } from "@/lib/auth";

const WS_URL = process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:8080";

export type WSMessage = {
  type: "telemetry_event" | "session_update" | "alert" | "status_update" | "connected" | "ping";
  timestamp: string;
  payload?: unknown;
  message?: string;
  ts?: number;
};

interface UseWebSocketReturn {
  messages: WSMessage[];
  lastMessage: WSMessage | null;
  isConnected: boolean;
  connectionError: string | null;
}

export function useWebSocket(): UseWebSocketReturn {
  const [messages, setMessages] = useState<WSMessage[]>([]);
  const [lastMessage, setLastMessage] = useState<WSMessage | null>(null);
  const [isConnected, setIsConnected] = useState(false);
  const [connectionError, setConnectionError] = useState<string | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reconnectDelay = useRef(1000);

  useEffect(() => {
    let disposed = false;

    const schedule = (delay: number) => {
      if (disposed) return;
      reconnectTimer.current = setTimeout(connect, delay);
    };

    function connect() {
      if (disposed || wsRef.current?.readyState === WebSocket.OPEN) return;

      // Browsers cannot set headers on WebSocket upgrades, so the operator token
      // travels as a query parameter (the API accepts it only on /ws and SSE).
      const token = getToken();
      if (!token) {
        schedule(5000);
        return;
      }

      try {
        const ws = new WebSocket(`${WS_URL}/ws/live?token=${encodeURIComponent(token)}`);
        wsRef.current = ws;

        ws.onopen = () => {
          setIsConnected(true);
          setConnectionError(null);
          reconnectDelay.current = 1000;
        };

        ws.onmessage = (event) => {
          try {
            const msg: WSMessage = JSON.parse(event.data);
            if (msg.type === "ping") return;

            setLastMessage(msg);
            setMessages((prev) => [msg, ...prev].slice(0, 200)); // Keep last 200 messages.
          } catch {
            // Ignore malformed messages.
          }
        };

        ws.onerror = () => {
          setConnectionError("WebSocket connection error");
        };

        ws.onclose = () => {
          setIsConnected(false);
          wsRef.current = null;
          // Exponential backoff reconnect.
          const delay = Math.min(reconnectDelay.current * 2, 30000);
          reconnectDelay.current = delay;
          schedule(delay);
        };
      } catch (err) {
        setConnectionError(`Connection failed: ${err}`);
        schedule(reconnectDelay.current);
      }
    }

    connect();
    return () => {
      disposed = true;
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current);
      wsRef.current?.close();
    };
  }, []);

  return { messages, lastMessage, isConnected, connectionError };
}
