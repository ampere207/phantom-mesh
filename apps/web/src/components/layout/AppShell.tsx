"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { Sidebar } from "./Sidebar";
import { AUTH_CHANGED_EVENT, isAuthenticated, redirectToLogin } from "@/lib/auth";

// Pages anyone can open. Everything else needs an operator session.
const PUBLIC_PATHS = ["/", "/login"];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const isPublic = PUBLIC_PATHS.includes(pathname);
  const [authed, setAuthed] = useState<boolean | null>(null);

  useEffect(() => {
    const check = () => setAuthed(isAuthenticated());
    check();
    window.addEventListener(AUTH_CHANGED_EVENT, check);
    window.addEventListener("storage", check);
    return () => {
      window.removeEventListener(AUTH_CHANGED_EVENT, check);
      window.removeEventListener("storage", check);
    };
  }, [pathname]);

  useEffect(() => {
    if (!isPublic && authed === false) redirectToLogin();
  }, [authed, isPublic]);

  if (pathname === "/login") {
    return <main style={{ minHeight: "100vh", background: "var(--bg-base)" }}>{children}</main>;
  }

  // Avoid flashing protected content before the session check has run.
  const ready = isPublic || authed === true;

  return (
    <div style={{ display: "flex", height: "100vh", overflow: "hidden" }}>
      <Sidebar />
      <main
        style={{
          flex: 1,
          overflowY: "auto",
          background: "var(--bg-base)",
        }}
      >
        {ready ? children : null}
      </main>
    </div>
  );
}
