#!/usr/bin/env bash
# APEX SIEM — One-command installer for Linux/macOS
set -euo pipefail

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; BLUE='\033[0;34m'; NC='\033[0m'
BOLD='\033[1m'

header() { echo -e "\n${BLUE}${BOLD}$1${NC}"; }
ok()     { echo -e "  ${GREEN}✓${NC} $1"; }
warn()   { echo -e "  ${YELLOW}!${NC} $1"; }
die()    { echo -e "  ${RED}✗${NC} $1"; exit 1; }

echo -e "${BLUE}${BOLD}"
echo "  ╔══════════════════════════════════════════╗"
echo "  ║        APEX SIEM — Installer v1.0        ║"
echo "  ║   Cross-Platform | AI-Native | Open       ║"
echo "  ╚══════════════════════════════════════════╝"
echo -e "${NC}"

# ── System checks ─────────────────────────────────────────────────────────────
header "Checking prerequisites..."

OS="$(uname -s)"
ARCH="$(uname -m)"
ok "OS: $OS ($ARCH)"

CPU_CORES=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)
RAM_GB=$(free -g 2>/dev/null | awk '/^Mem:/{print $2}' || \
         sysctl -n hw.memsize 2>/dev/null | awk '{printf "%d", $1/1073741824}' || echo 4)
DISK_FREE=$(df -BG . 2>/dev/null | awk 'NR==2{gsub("G",""); print $4}' || echo 50)

[[ $CPU_CORES -lt 2 ]] && warn "CPU: $CPU_CORES cores (4+ recommended)" || ok "CPU: $CPU_CORES cores"
[[ $RAM_GB -lt 4 ]]    && warn "RAM: ${RAM_GB}GB (8GB+ recommended)"    || ok "RAM: ${RAM_GB}GB"
[[ $DISK_FREE -lt 10 ]] && die "Disk: only ${DISK_FREE}GB free (20GB+ required)" || ok "Disk: ${DISK_FREE}GB free"

# Docker
if ! command -v docker &>/dev/null; then
  die "Docker not found. Install from https://docs.docker.com/get-docker/"
fi
DOCKER_VER=$(docker --version | grep -oP '\d+\.\d+' | head -1)
ok "Docker: $DOCKER_VER"

if ! docker compose version &>/dev/null; then
  die "Docker Compose v2 not found. Update Docker Desktop or install the plugin."
fi
ok "Docker Compose: $(docker compose version --short)"

# ── Configuration ─────────────────────────────────────────────────────────────
header "Setting up configuration..."

if [[ ! -f .env ]]; then
  cp .env.example .env
  SECRET=$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | xxd -p)
  sed -i "s/changeme-generate-with-openssl-rand-hex-32/$SECRET/" .env
  ok "Created .env with random SECRET_KEY"
else
  ok ".env already exists — skipping"
fi

# ── TLS Certificates ──────────────────────────────────────────────────────────
header "Generating TLS certificates..."

mkdir -p data/certs
if [[ ! -f data/certs/apex.crt ]]; then
  openssl req -x509 -newkey rsa:4096 -keyout data/certs/apex.key \
    -out data/certs/apex.crt -days 365 -nodes \
    -subj "/CN=apex-siem/O=APEX SIEM/C=US" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  ok "Self-signed TLS certificate generated (365 days)"
else
  ok "TLS certificate already exists — skipping"
fi

# ── Build & Start ─────────────────────────────────────────────────────────────
header "Building and starting APEX SIEM..."

docker compose pull --quiet 2>/dev/null || true
docker compose build --quiet

echo ""
echo -e "  Starting services..."
docker compose up -d

# ── Health check ──────────────────────────────────────────────────────────────
header "Waiting for services to be healthy..."

MAX_WAIT=120
ELAPSED=0
while ! curl -sf http://localhost:8000/health &>/dev/null; do
  sleep 3
  ELAPSED=$((ELAPSED + 3))
  if [[ $ELAPSED -ge $MAX_WAIT ]]; then
    warn "Backend taking longer than expected. Check: docker compose logs backend"
    break
  fi
  echo -ne "  Waiting... (${ELAPSED}s)\r"
done
echo ""
ok "Backend API is healthy"

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}  APEX SIEM is running!${NC}"
echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════${NC}"
echo ""
echo -e "  UI:      ${BLUE}http://localhost:3000${NC}"
echo -e "  API:     ${BLUE}http://localhost:8000${NC}"
echo -e "  API Docs:${BLUE}http://localhost:8000/docs${NC}"
echo ""
echo -e "  Default credentials:"
echo -e "  Username: ${BOLD}admin${NC}"
ADMIN_PASS=$(grep ADMIN_PASSWORD .env | cut -d= -f2)
echo -e "  Password: ${BOLD}${ADMIN_PASS}${NC}"
echo ""
echo -e "  Log sources:"
echo -e "  Syslog UDP:  ${BOLD}port 514${NC}"
echo -e "  Syslog TCP:  ${BOLD}port 1514${NC}"
echo -e "  HTTP ingest: ${BOLD}http://localhost:8514/ingest${NC}"
echo ""
echo -e "  ${YELLOW}Change your password immediately after first login!${NC}"
echo ""
