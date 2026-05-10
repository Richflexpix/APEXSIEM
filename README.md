# APEX SIEM v1.0

> World-class, open-architecture Security Information and Event Management platform.
> Cross-platform · AI-native · Zero lock-in · One-command deploy.

---

## Quick Start

### Linux / macOS
```bash
git clone <repo> apex-siem && cd apex-siem
chmod +x install.sh && ./install.sh
```

### Windows
```powershell
cd apex-siem
.\install.ps1
```

### Manual (Docker Compose)
```bash
cp .env.example .env          # Edit .env with your settings
docker compose up -d          # Start all services
```

**Access:** http://localhost:3000 | **Default login:** `admin` / `ApexSIEM2024!`

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        APEX SIEM                            │
├──────────────┬──────────────┬────────────────┬──────────────┤
│   INGEST     │    DETECT    │   INVESTIGATE  │    NOTIFY    │
│              │              │                │              │
│ Syslog UDP   │ Sigma Engine │ AQL Query Lang │ Email/Slack  │
│ Syslog TCP   │ YARA Engine  │ Timeline View  │ Teams/PD     │
│ HTTP REST    │ ML Anomaly   │ Attack Graph   │ Webhooks     │
│ Beats Proto  │ Correlation  │ Case Mgmt      │ PagerDuty    │
│ Cloud Pulls  │ IOC Matching │ Hunt Notebooks │              │
├──────────────┴──────────────┴────────────────┴──────────────┤
│              STORAGE                                         │
│  Hot (SQLite/ClickHouse) → Warm (Parquet) → Cold (S3)       │
└─────────────────────────────────────────────────────────────┘
```

---

## Log Sources

### Syslog (UDP/TCP)
```bash
# Linux rsyslog — add to /etc/rsyslog.conf:
*.* @your-apex-server:514          # UDP
*.* @@your-apex-server:1514        # TCP

# Test immediately:
logger -n localhost -P 514 "Test event from $(hostname)"
```

### HTTP Ingest API
```bash
curl -X POST http://localhost:8514/ingest \
  -H "Content-Type: application/json" \
  -d '{"host":"webserver01","event_type":"authentication","user":"alice","outcome":"failure","src_ip":"185.220.101.1"}'
```

### Windows (via rsyslog or NXLog)
```
# NXLog config (nxlog.conf):
<Output apex>
  Module om_tcp
  Host apex-siem-server
  Port 1514
  OutputType LineBased
</Output>
```

### Windows Event Log via PowerShell
```powershell
# Ship events directly:
Get-WinEvent -LogName Security -MaxEvents 100 | ForEach-Object {
  $body = @{ EventID=$_.Id; Computer=$_.MachineName; Message=$_.Message } | ConvertTo-Json
  Invoke-RestMethod -Uri http://apex-server:8514/ingest -Method Post -Body $body -ContentType "application/json"
}
```

---

## Detection Rules

Rules are stored in `rules/` as Sigma YAML files and auto-loaded on startup.

### Built-in Rules
| Rule | MITRE | Severity |
|------|-------|----------|
| PowerShell Encoded Command | T1059.001, T1027 | High |
| LSASS Credential Dumping | T1003.001 | Critical |
| Scheduled Task Persistence | T1053.005 | Medium |
| Audit Log Cleared | T1070.001 | High |
| WMI Lateral Movement | T1047 | High |
| SSH Brute Force | T1110 | Medium |
| Suspicious Sudo | T1548.003 | High |
| Suspicious Cron Download | T1053.003 | High |

### Adding Custom Rules
Drop any Sigma v2 YAML file into `rules/` and restart — or use the UI:
1. Navigate to **Detection Rules** → **New Rule**
2. Paste your Sigma YAML
3. Set status to **Production** and click **Create**

### Import Community Rules
```bash
# Download Elastic Detection Rules (3,000+ rules):
git clone https://github.com/elastic/detection-rules.git /tmp/rules
find /tmp/rules -name "*.toml" | head -20  # Convert as needed

# Import via API:
curl -X POST http://localhost:8000/api/v1/rules/import-sigma \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d @- <<EOF
{"name":"bulk-import","rule_yaml":"$(cat rules.yml | base64)"}
EOF
```

---

## API Reference

Full OpenAPI spec: http://localhost:8000/docs

### Authentication
```bash
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/token \
  -d "username=admin&password=ApexSIEM2024!" | jq -r .access_token)
```

### Query Events
```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/v1/events/?hours=24&severity_min=40&limit=50"
```

### Get Alerts
```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/v1/alerts/?status=open&severity_label=critical"
```

### Dashboard Overview
```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/v1/dashboard/overview?hours=24"
```

---

## Configuration

Edit `.env` before starting:

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | JWT signing key — **CHANGE THIS** | changeme |
| `ADMIN_PASSWORD` | Initial admin password | ApexSIEM2024! |
| `RETENTION_DAYS` | Event retention period | 90 |
| `SLACK_WEBHOOK_URL` | Slack alert notifications | (empty) |
| `SMTP_HOST` | Email notifications | (empty) |
| `OLLAMA_URL` | Local LLM for AI analysis | (empty) |
| `ALIENVAULT_OTX_API_KEY` | Threat intel feed | (empty) |
| `GEOIP_ENABLED` | GeoIP enrichment | true |

---

## Minimum Requirements

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 2 cores | 8+ cores |
| RAM | 4 GB | 16+ GB |
| Disk | 20 GB | 500+ GB |
| OS | Any with Docker | Ubuntu 22.04 / Windows Server 2022 |

---

## Phase 2 Features

- [x] **UEBA behavioral baselines** — Isolation Forest anomaly detection per entity; impossible travel detection; risk score 0-100
- [x] **DGA domain detection** — Character n-gram ML model; Shannon entropy + bigram probability + consonant ratio scoring; no external data needed
- [x] **C2 beaconing detection** — Pure-Python FFT on inter-arrival time series; coefficient of variation threshold; dedup alert management
- [x] **Kubernetes Helm chart** — Full Helm chart with HPA, PDB, ingress, syslog LoadBalancer, ClickHouse dependency, sane defaults
- [x] **ClickHouse hot-tier** — Drop-in adapter for 100k+ EPS; `ReplacingMergeTree` with time-based partitioning and TTL; enable with `STORAGE_BACKEND=clickhouse`
- [x] **MISP / TAXII 2.1** — Async TAXII 2.1 client (STIX pattern parser); MISP REST API client; background import; manual IOC management UI
- [x] **LLM triage assistant** — Ollama-powered alert explanation, AQL query generation, event summarization, rule explanation; stays 100% on-premise
- [x] **Mobile companion app** — React Native / Expo app (iOS + Android); SOC dashboard, alert triage, compliance view, secure credential storage
- [x] **Multi-tenancy / MSSP mode** — Tenant isolation at DB level; tenant_id columns on events/alerts/cases; MSSP admin role; per-tenant stats API
- [x] **Compliance reporting** — PCI-DSS v4.0, HIPAA Security Rule, SOC 2 Type II automated control evidence; plain-text export; frontend dashboard

### Helm Deployment

```bash
# Install with Helm
helm install apex-siem ./helm/apex-siem \
  --set backend.env.SECRET_KEY=$(openssl rand -hex 32) \
  --set backend.env.ADMIN_PASSWORD=MySecretPass \
  --set ingress.hosts[0].host=apex.yourorg.com

# Enable ClickHouse for high-EPS environments
helm install apex-siem ./helm/apex-siem \
  --set clickhouse.enabled=true \
  --set backend.env.STORAGE_BACKEND=clickhouse
```

### LLM Setup

```bash
# Install Ollama on the SIEM host
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.2

# Add to .env:
OLLAMA_URL=http://host.docker.internal:11434
OLLAMA_MODEL=llama3.2
```

### MISP / TAXII Import

```bash
# Import from TAXII 2.1 server (background import)
curl -X POST http://localhost:8000/api/v1/threat-intel/import/taxii \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://your-taxii-server/", "api_key": "your-key"}'

# Import from MISP
curl -X POST http://localhost:8000/api/v1/threat-intel/import/misp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://your-misp/", "api_key": "your-misp-key"}'
```

### Mobile App

```bash
cd mobile
npm install
npx expo start        # Launch Expo dev server
npx expo start --ios  # iOS simulator
npx expo start --android  # Android emulator
npx eas build --platform android  # Production build
```

---

## License

MIT License — free to use, modify, and deploy. No per-GB pricing. Ever.
