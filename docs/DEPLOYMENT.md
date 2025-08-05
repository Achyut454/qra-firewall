# QRA-Firewall Deployment Guide

## 🚀 Production Deployment

### Prerequisites

- Docker & Docker Compose
- PostgreSQL 14+
- Redis 7+
- Node.js 18+
- Rust 1.70+
- Python 3.9+
- Ruby 3.0+

### Environment Variables

Create a `.env` file in the root directory:

```bash
# Database
DATABASE_URL=postgresql://qra_user:qra_password@localhost:5432/qra_firewall
REDIS_URL=redis://localhost:6379/0

# Rails
SECRET_KEY_BASE=your_secret_key_here
RAILS_ENV=production

# API Keys
QRA_API_KEY=your_api_key_here
ETHERSCAN_API_KEY=your_etherscan_key
POLYGONSCAN_API_KEY=your_polygonscan_key
BSCSCAN_API_KEY=your_bscscan_key

# Blockchain RPC URLs
ETHEREUM_RPC_URL=https://mainnet.infura.io/v3/YOUR_PROJECT_ID
POLYGON_RPC_URL=https://polygon-rpc.com
BSC_RPC_URL=https://bsc-dataseed.binance.org

# AI Engine
OPENAI_API_KEY=your_openai_key
HUGGINGFACE_API_KEY=your_huggingface_key

# Monitoring
SENTRY_DSN=your_sentry_dsn
```

### Step-by-Step Deployment

1. **Clone and Setup**
   ```bash
   git clone https://github.com/your-org/qra-firewall.git
   cd qra-firewall
   cp .env.example .env
   # Edit .env with your values
   ```

2. **Build and Start Services**
   ```bash
   make docker-build
   make docker-up
   ```

3. **Initialize Database**
   ```bash
   make db-migrate
   make db-seed
   ```

4. **Deploy Smart Contracts**
   ```bash
   make contracts
   ```

5. **Train AI Models**
   ```bash
   make ai-train
   ```

6. **Verify Deployment**
   ```bash
   make health
   ```

### Monitoring Setup

1. **Start Monitoring Stack**
   ```bash
   make monitor
   ```

2. **Configure Grafana Dashboards**
   - Import dashboards from `monitoring/grafana/dashboards/`
   - Configure data sources in `monitoring/grafana/datasources/`

3. **Set up Alerts**
   - Configure alerting rules in Prometheus
   - Set up notification channels in Grafana

### SSL/TLS Configuration

1. **Generate SSL Certificates**
   ```bash
   mkdir -p ssl
   openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
     -keyout ssl/nginx.key -out ssl/nginx.crt
   ```

2. **Update Nginx Configuration**
   - Edit `nginx.conf` with your domain
   - Configure SSL settings

3. **Restart Nginx**
   ```bash
   docker-compose restart nginx
   ```

### Scaling Considerations

#### Horizontal Scaling

1. **Load Balancer Setup**
   ```bash
   # Use multiple backend instances
   docker-compose up -d --scale backend=3
   ```

2. **Database Scaling**
   - Set up read replicas
   - Configure connection pooling

3. **Redis Cluster**
   ```bash
   # Use Redis Cluster for high availability
   docker-compose -f docker-compose.cluster.yml up -d
   ```

#### Performance Optimization

1. **CDN Configuration**
   - Configure CloudFlare or AWS CloudFront
   - Cache static assets

2. **Database Optimization**
   ```sql
   -- Create indexes for performance
   CREATE INDEX idx_malicious_addresses_chain_id ON malicious_addresses(chain_id);
   CREATE INDEX idx_threat_reports_created_at ON threat_reports(created_at);
   ```

3. **Caching Strategy**
   - Redis for session storage
   - CDN for static content
   - Browser caching for extension resources

### Backup Strategy

1. **Database Backups**
   ```bash
   # Automated daily backups
   crontab -e
   # Add: 0 2 * * * /path/to/qra-firewall/scripts/backup.sh
   ```

2. **Configuration Backups**
   ```bash
   # Backup configuration files
   tar -czf config_backup_$(date +%Y%m%d).tar.gz \
     .env docker-compose.yml nginx.conf
   ```

### Security Hardening

1. **Network Security**
   ```bash
   # Configure firewall rules
   ufw allow 80/tcp
   ufw allow 443/tcp
   ufw allow 22/tcp
   ufw enable
   ```

2. **Container Security**
   ```bash
   # Run containers as non-root
   # Use security profiles
   # Regular security updates
   ```

3. **API Security**
   - Rate limiting
   - API key rotation
   - Input validation
   - SQL injection prevention

### Troubleshooting

#### Common Issues

1. **Database Connection Issues**
   ```bash
   # Check database status
   docker-compose exec postgres pg_isready -U qra_user
   
   # Check logs
   docker-compose logs postgres
   ```

2. **AI Engine Issues**
   ```bash
   # Check model loading
   docker-compose exec ai-engine python -c "import torch; print(torch.__version__)"
   
   # Check GPU availability
   nvidia-smi
   ```

3. **Memory Issues**
   ```bash
   # Monitor memory usage
   docker stats
   
   # Increase memory limits in docker-compose.yml
   ```

#### Log Analysis

1. **Centralized Logging**
   ```bash
   # Use ELK stack for log analysis
   docker-compose -f docker-compose.logging.yml up -d
   ```

2. **Error Tracking**
   - Configure Sentry for error tracking
   - Set up alerting for critical errors

### Maintenance

#### Regular Maintenance Tasks

1. **Weekly**
   - Review security logs
   - Update dependencies
   - Monitor performance metrics

2. **Monthly**
   - Security audit
   - Backup verification
   - Performance optimization

3. **Quarterly**
   - Full system review
   - Capacity planning
   - Disaster recovery testing

#### Update Procedures

1. **Zero-Downtime Updates**
   ```bash
   # Blue-green deployment
   docker-compose -f docker-compose.prod.yml up -d --scale backend=2
   docker-compose -f docker-compose.prod.yml up -d backend_new
   # Switch traffic
   docker-compose -f docker-compose.prod.yml down backend_old
   ```

2. **Database Migrations**
   ```bash
   # Run migrations with zero downtime
   docker-compose exec backend bundle exec rails db:migrate
   ```

### Disaster Recovery

1. **Recovery Procedures**
   ```bash
   # Restore from backup
   docker-compose exec postgres psql -U qra_user qra_firewall < backup.sql
   
   # Restart services
   docker-compose restart
   ```

2. **Failover Configuration**
   - Set up secondary database
   - Configure automatic failover
   - Test recovery procedures

### Performance Monitoring

1. **Key Metrics**
   - Transaction processing time
   - AI analysis latency
   - Database query performance
   - Memory and CPU usage

2. **Alerting**
   - Set up alerts for critical metrics
   - Configure escalation procedures
   - Monitor SLA compliance

### Compliance

1. **Data Protection**
   - GDPR compliance
   - Data encryption at rest and in transit
   - Data retention policies

2. **Audit Trail**
   - Log all security events
   - Maintain audit records
   - Regular compliance reviews
