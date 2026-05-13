"use client";

import { useEffect, useRef, useState, useCallback } from "react";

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

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    try {
      const ws = new WebSocket(`${WS_URL}/ws/live`);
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
          setMessages((prev) => {
            const next = [msg, ...prev];
            return next.slice(0, 200); // Keep last 200 messages.
          });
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
        reconnectTimer.current = setTimeout(connect, delay);
      };
    } catch (err) {
      setConnectionError(`Connection failed: ${err}`);
      reconnectTimer.current = setTimeout(connect, reconnectDelay.current);
    }
  }, []);

  useEffect(() => {
    connect();
    return () => {
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current);
      wsRef.current?.close();
    };
  }, [connect]);

  return { messages, lastMessage, isConnected, connectionError };
}
