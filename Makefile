# QRA-Firewall Makefile
# Comprehensive build and deployment commands

.PHONY: help install dev test deploy clean docker-build docker-up docker-down

# Default target
help:
	@echo "QRA-Firewall - Quantum-Resistant, AI-Driven Web3 Threat Firewall"
	@echo ""
	@echo "Available commands:"
	@echo "  install     - Install all dependencies"
	@echo "  dev         - Start development environment"
	@echo "  test        - Run all tests"
	@echo "  deploy      - Deploy to production"
	@echo "  clean       - Clean build artifacts"
	@echo "  docker-build- Build all Docker images"
	@echo "  docker-up   - Start all services with Docker Compose"
	@echo "  docker-down - Stop all services"
	@echo "  contracts   - Compile and deploy smart contracts"
	@echo "  ai-train    - Train AI models"
	@echo "  security    - Run security audit"

# Install all dependencies
install:
	@echo "Installing dependencies..."
	
	# Install Rust dependencies
	cd quantum-layer && cargo build
	cd contracts/solana && cargo build
	
	# Install Python dependencies
	cd ai-engine && pip install -r requirements.txt
	
	# Install Node.js dependencies
	cd frontend/extension && npm install
	cd frontend/dashboard && npm install
	
	# Install Ruby dependencies
	cd backend && bundle install
	
	# Install Go dependencies
	cd indexer && go mod download
	
	@echo "Dependencies installed successfully!"

# Start development environment
dev:
	@echo "Starting development environment..."
	docker-compose up -d postgres redis
	sleep 5
	docker-compose up -d backend ai-engine indexer
	sleep 10
	docker-compose up -d frontend
	@echo "Development environment started!"
	@echo "Dashboard: http://localhost:4000"
	@echo "API: http://localhost:3000"
	@echo "AI Engine: http://localhost:8000"

# Run all tests
test:
	@echo "Running tests..."
	
	# Rust tests
	cd quantum-layer && cargo test
	cd contracts/solana && cargo test
	
	# Python tests
	cd ai-engine && python -m pytest tests/
	
	# JavaScript tests
	cd frontend/extension && npm test
	cd frontend/dashboard && npm test
	
	# Ruby tests
	cd backend && bundle exec rspec
	
	# Go tests
	cd indexer && go test ./...
	
	@echo "All tests completed!"

# Deploy to production
deploy:
	@echo "Deploying to production..."
	
	# Build production images
	docker-compose -f docker-compose.prod.yml build
	
	# Deploy with zero downtime
	docker-compose -f docker-compose.prod.yml up -d
	
	# Run database migrations
	docker-compose -f docker-compose.prod.yml exec backend bundle exec rails db:migrate
	
	@echo "Deployment completed!"

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	
	# Clean Rust artifacts
	cd quantum-layer && cargo clean
	cd contracts/solana && cargo clean
	
	# Clean Python artifacts
	cd ai-engine && find . -type d -name __pycache__ -delete
	cd ai-engine && find . -name "*.pyc" -delete
	
	# Clean Node.js artifacts
	cd frontend/extension && rm -rf node_modules
	cd frontend/dashboard && rm -rf node_modules
	
	# Clean Docker artifacts
	docker system prune -f
	
	@echo "Cleanup completed!"

# Docker commands
docker-build:
	@echo "Building Docker images..."
	docker-compose build --no-cache
	@echo "Docker images built successfully!"

docker-up:
	@echo "Starting Docker services..."
	docker-compose up -d
	@echo "Docker services started!"

docker-down:
	@echo "Stopping Docker services..."
	docker-compose down
	@echo "Docker services stopped!"

# Smart contract commands
contracts:
	@echo "Compiling and deploying smart contracts..."
	
	# Compile EVM contracts
	cd contracts/evm && npx hardhat compile
	cd contracts/evm && npx hardhat deploy --network mainnet
	
	# Compile Solana contracts
	cd contracts/solana && anchor build
	cd contracts/solana && anchor deploy
	
	@echo "Smart contracts deployed!"

# AI model training
ai-train:
	@echo "Training AI models..."
	cd ai-engine && python train_models.py
	@echo "AI models trained successfully!"

# Security audit
security:
	@echo "Running security audit..."
	
	# Rust security audit
	cd quantum-layer && cargo audit
	cd contracts/solana && cargo audit
	
	# Python security audit
	cd ai-engine && safety check
	
	# Node.js security audit
	cd frontend/extension && npm audit
	cd frontend/dashboard && npm audit
	
	# Ruby security audit
	cd backend && bundle audit
	
	@echo "Security audit completed!"

# Database commands
db-migrate:
	@echo "Running database migrations..."
	docker-compose exec backend bundle exec rails db:migrate
	@echo "Migrations completed!"

db-seed:
	@echo "Seeding database..."
	docker-compose exec backend bundle exec rails db:seed
	@echo "Database seeded!"

# Monitoring commands
monitor:
	@echo "Starting monitoring..."
	docker-compose up -d prometheus grafana
	@echo "Monitoring started!"
	@echo "Prometheus: http://localhost:9090"
	@echo "Grafana: http://localhost:3001"

# Backup commands
backup:
	@echo "Creating backup..."
	docker-compose exec postgres pg_dump -U qra_user qra_firewall > backup_$(date +%Y%m%d_%H%M%S).sql
	@echo "Backup created!"

# Logs commands
logs:
	@echo "Showing logs..."
	docker-compose logs -f

logs-backend:
	docker-compose logs -f backend

logs-ai:
	docker-compose logs -f ai-engine

# Health check
health:
	@echo "Checking service health..."
	curl -f http://localhost:3000/health || echo "Backend: FAILED"
	curl -f http://localhost:8000/health || echo "AI Engine: FAILED"
	curl -f http://localhost:4000 || echo "Frontend: FAILED"
	@echo "Health check completed!"
