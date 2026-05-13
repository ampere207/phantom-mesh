import type { Metadata } from "next";
import "./globals.css";
import { Sidebar } from "@/components/layout/Sidebar";

export const metadata: Metadata = {
  title: "PhantomMesh — Adaptive Cyber Deception Platform",
  description:
    "PhantomMesh is a production-grade adaptive deception infrastructure platform for deploying deceptive services, capturing attacker intelligence, and dynamically mutating attack surfaces.",
  keywords: ["cyber deception", "honeypot", "threat intelligence", "security operations"],
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap"
          rel="stylesheet"
        />
      </head>
      <body>
        <div style={{ display: "flex", height: "100vh", overflow: "hidden" }}>
          <Sidebar />
          <main
            style={{
              flex: 1,
              overflowY: "auto",
              background: "var(--bg-base)",
            }}
          >
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
