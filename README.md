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

## Phase 2 Roadmap

- [ ] UEBA behavioral baselines (Isolation Forest)
- [ ] DGA domain detection (n-gram ML model)
- [ ] C2 beaconing detection (FFT analysis)
- [ ] Full Kubernetes Helm chart
- [ ] ClickHouse hot-tier swap (100k+ EPS)
- [ ] MISP / TAXII 2.1 feed integration
- [ ] LLM triage assistant (Ollama integration)
- [ ] Mobile companion app (React Native)
- [ ] Multi-tenancy / MSSP mode
- [ ] Compliance reporting (PCI-DSS, HIPAA, SOC 2)

---

## License

MIT License — free to use, modify, and deploy. No per-GB pricing. Ever.
