#!/bin/bash
# PhantomMesh — Development Environment Setup Script

set -e

echo "🚀 Setting up PhantomMesh development environment..."

# 1. Initialize Backend
echo "📦 Tidying Go modules..."
cd apps/api
go mod tidy
cd ../..

# 2. Initialize Frontend
echo "📦 Installing frontend dependencies..."
cd apps/web
npm install
cd ../..

# 3. Create Docker network
echo "🌐 Creating Docker network..."
docker network create phantommesh_deception 2>/dev/null || true

echo "✅ Setup complete!"
echo "Run 'docker-compose up -d' to start the infrastructure."
echo "Then run 'go run main.go' in apps/api and 'npm run dev' in apps/web."
