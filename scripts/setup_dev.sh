#!/bin/bash
# PhantomMesh — Development Environment Setup Script

set -e

echo "🚀 Setting up PhantomMesh development environment..."

# 1. Environment file with freshly generated secrets
if [ ! -f .env ]; then
  echo "🔐 Creating .env with random secrets..."
  cp .env.example .env
  for key in JWT_SECRET INGEST_TOKEN; do
    secret=$(openssl rand -hex 32)
    sed -i.bak "s|^${key}=.*|${key}=${secret}|" .env
  done
  admin_pw=$(openssl rand -base64 18 | tr -d '/+=')
  sed -i.bak "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=${admin_pw}|" .env
  rm -f .env.bak
  echo "   Operator login: admin / ${admin_pw}  (stored in .env)"
fi

# 2. Initialize Backend
echo "📦 Tidying Go modules..."
(cd apps/api && go mod tidy)

# 3. Initialize Frontend
echo "📦 Installing frontend dependencies..."
(cd apps/web && npm install)

# 4. Create Docker network
echo "🌐 Creating Docker network..."
docker network create phantommesh_deception 2>/dev/null || true

echo "✅ Setup complete!"
echo "Run 'docker compose up -d --build' to start the full stack."
echo "For local development: 'docker compose up -d postgres redis neo4j docker-proxy',"
echo "then 'go run main.go' in apps/api and 'npm run dev' in apps/web."
