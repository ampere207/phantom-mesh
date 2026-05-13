# PhantomMesh — Adaptive Cyber Deception Platform

PhantomMesh is a production-grade infrastructure-native cyber deception platform. It allows security teams to deploy deceptive services (honeypots), capture attacker intelligence, and dynamically mutate attack surfaces to generate actionable threat intelligence.

## 🚀 Phase 1: Core Infrastructure

Phase 1 establishes the complete foundational infrastructure of the platform:

- **Modular Go Backend**: Domain-driven design with Docker orchestration, telemetry pipelines, and real-time event streaming.
- **Next.js 15 UI**: Premium operational interface with React Flow topology mapping and xterm.js session replay.
- **Deception Orchestration**: Automated deployment of Cowrie SSH, OpenCanary, and custom deceptive services.

## 🚀 Phase 2: Adaptive Intelligence

- **Attacker Fingerprinting Engine**: Tracks behavioral signatures across sessions using behavioral hashing and command sequence analysis.
- **Adaptive Deception Engine**: Real-time infrastructure mutation in response to attacker actions (decoys, banner rotation, fake service exposure).
- **Graph Intelligence**: Advanced Neo4j path analysis and relationship clustering.
- **AI Enrichment**: Gemini-powered behavioral summaries and attack narrative generation.
- **Live Mesh Evolution**: Topology visualization now reflects dynamic mutation and intelligence metadata.

## 🛠️ Architecture

- **API**: Go 1.25, Fiber, zap, pgx, redis-go, neo4j-go-driver, Docker SDK.
- **Web**: Next.js 15, React Flow, xterm.js, Radix UI, Tailwind CSS.
- **Data**: PostgreSQL (Metadata), Neo4j (Behavioral Graph), Redis (Live Feed/PubSub).
- **Honeypots**: Isolated Docker containers running Cowrie, OpenCanary, and Custom services.

## 🏃 Getting Started

### Prerequisites

- Docker & Docker Compose
- Go 1.23+ (for local development)
- Node.js 20+ (for local development)

### Deployment

1. **Spin up the infrastructure**:
   ```bash
   docker-compose up -d
   ```

2. **Access the platform**:
   - Web UI: [http://localhost:3000](http://localhost:3000)
   - API: [http://localhost:8080](http://localhost:8080)
   - Neo4j: [http://localhost:7474](http://localhost:7474)

### Development Setup

1. **Backend**:
   ```bash
   cd apps/api
   go mod tidy
   go run main.go
   ```

2. **Frontend**:
   ```bash
   cd apps/web
   npm install
   npm run dev
   ```

## 🛡️ Deceptive Services

- **Cowrie**: SSH/Telnet honeypot (Port 2222).
- **OpenCanary**: Multi-protocol canary (HTTP, FTP, SMTP, Port Scan).
- **Fake Admin**: corporate login panel capture (Port 9090).
- **Fake API**: Internal microservice simulation.

## 📊 MITRE ATT&CK Mapping

PhantomMesh automatically maps captured events to MITRE ATT&CK tactics and techniques:
- **Initial Access**: Credential probing, brute force.
- **Discovery**: Port scanning, network enumeration.
- **Execution**: Command injection, shell interactions.
- **Exfiltration**: File downloads.

---
Built by Antigravity — Advanced Agentic Coding @ Google Deepmind
