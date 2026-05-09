# APEX SIEM -- One-command installer for Windows
# Requires PowerShell 5.1+
param([switch]$SkipChecks)

$ErrorActionPreference = "Stop"

function Write-Header { param($msg) Write-Host "" ; Write-Host "  >> $msg" -ForegroundColor Cyan }
function Write-Ok     { param($msg) Write-Host "  [OK] $msg" -ForegroundColor Green }
function Write-Warn   { param($msg) Write-Host "  [!]  $msg" -ForegroundColor Yellow }
function Write-Fail   { param($msg) Write-Host "  [X]  $msg" -ForegroundColor Red ; exit 1 }

Write-Host ""
Write-Host "  +==========================================+" -ForegroundColor Cyan
Write-Host "  |        APEX SIEM - Installer v1.0        |" -ForegroundColor Cyan
Write-Host "  |   Cross-Platform | AI-Native | Open      |" -ForegroundColor Cyan
Write-Host "  +==========================================+" -ForegroundColor Cyan
Write-Host ""

# ---- System checks -----------------------------------------------------------
Write-Header "Checking prerequisites..."

$cpu   = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
$ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
$disk  = [math]::Round((Get-PSDrive -Name ($PWD.Drive.Name)).Free / 1GB)

if ($cpu -lt 2)   { Write-Warn "CPU: $cpu cores (4+ recommended)" }   else { Write-Ok "CPU: $cpu cores" }
if ($ramGB -lt 4) { Write-Warn "RAM: ${ramGB}GB (8GB+ recommended)" } else { Write-Ok "RAM: ${ramGB}GB" }
if ($disk -lt 10) { Write-Fail "Disk: only ${disk}GB free (20GB+ required)" }
else              { Write-Ok "Disk: ${disk}GB free" }

# ---- Detect Docker -----------------------------------------------------------
Write-Header "Checking Docker..."

try {
    $dockerVer = docker --version
    Write-Ok "Docker: $dockerVer"
} catch {
    Write-Fail "Docker not found. Install from https://docs.docker.com/get-docker/ then re-run this script."
}

# Detect docker compose (plugin v2) vs docker-compose (standalone v1)
$script:ComposeCmd = $null

$testV2 = docker compose version 2>&1
if ($LASTEXITCODE -eq 0) {
    $script:ComposeCmd = "plugin"
    Write-Ok "Docker Compose v2 (plugin): $testV2"
} else {
    $testV1 = docker-compose --version 2>&1
    if ($LASTEXITCODE -eq 0) {
        $script:ComposeCmd = "standalone"
        Write-Ok "Docker Compose v1 (standalone): $testV1"
    } else {
        Write-Host ""
        Write-Host "  [X] Docker Compose not found." -ForegroundColor Red
        Write-Host ""
        Write-Host "  Install it using one of these methods:" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  Option 1 -- Docker Desktop (easiest, includes everything):" -ForegroundColor Yellow
        Write-Host "    https://docs.docker.com/desktop/install/windows-install/" -ForegroundColor White
        Write-Host ""
        Write-Host "  Option 2 -- Install Compose plugin manually:" -ForegroundColor Yellow
        Write-Host "    mkdir `$Env:ProgramFiles\Docker\cli-plugins" -ForegroundColor White
        Write-Host "    Invoke-WebRequest -Uri https://github.com/docker/compose/releases/latest/download/docker-compose-windows-x86_64.exe -OutFile `"`$Env:ProgramFiles\Docker\cli-plugins\docker-compose.exe`"" -ForegroundColor White
        Write-Host ""
        Write-Host "  Option 3 -- Quick workaround right now (standalone v1):" -ForegroundColor Yellow
        Write-Host "    Invoke-WebRequest -Uri https://github.com/docker/compose/releases/download/v2.32.4/docker-compose-windows-x86_64.exe -OutFile C:\Windows\System32\docker-compose.exe" -ForegroundColor White
        Write-Host ""
        exit 1
    }
}

function Invoke-Compose {
    param([string[]]$Args)
    if ($script:ComposeCmd -eq "plugin") {
        docker compose @Args
    } else {
        docker-compose @Args
    }
}

# ---- Configuration -----------------------------------------------------------
Write-Header "Setting up configuration..."

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    $bytes  = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
    $content = (Get-Content ".env" -Raw) -replace "changeme-generate-with-openssl-rand-hex-32", $secret
    [System.IO.File]::WriteAllText((Resolve-Path ".env"), $content)
    Write-Ok "Created .env with random SECRET_KEY"
} else {
    Write-Ok ".env already exists -- skipping key generation"
}

# ---- Data directories --------------------------------------------------------
New-Item -ItemType Directory -Force -Path "data\certs" | Out-Null
Write-Ok "Data directories ready"

# ---- Build & Start -----------------------------------------------------------
Write-Header "Building APEX SIEM containers (this may take a few minutes)..."

Invoke-Compose @("pull")
Invoke-Compose @("build")

Write-Header "Starting services..."
Invoke-Compose @("up", "-d")

if ($LASTEXITCODE -ne 0) {
    Write-Fail "Failed to start containers. Run: docker compose logs"
}
Write-Ok "Containers started"

# ---- Health check ------------------------------------------------------------
Write-Header "Waiting for backend to be ready..."

$maxWait = 120
$elapsed = 0
$healthy = $false

while ($elapsed -lt $maxWait) {
    try {
        $resp = Invoke-WebRequest -Uri "http://localhost:8000/health" -UseBasicParsing -TimeoutSec 3
        if ($resp.StatusCode -eq 200) {
            $healthy = $true
            break
        }
    } catch {
        # Not ready yet
    }
    Start-Sleep -Seconds 3
    $elapsed += 3
    Write-Host "  Waiting... ($elapsed`s / $maxWait`s max)" -ForegroundColor DarkGray
}

if (-not $healthy) {
    Write-Warn "Backend did not respond within ${maxWait}s"
    Write-Warn "Check logs with: docker compose logs backend"
} else {
    Write-Ok "Backend is healthy"
}

# ---- Done --------------------------------------------------------------------
$adminPass = ""
try {
    $envLine = Get-Content ".env" | Where-Object { $_ -match "^ADMIN_PASSWORD=" }
    $adminPass = $envLine -replace "^ADMIN_PASSWORD=", ""
} catch { }

Write-Host ""
Write-Host "  ================================================" -ForegroundColor Green
Write-Host "  APEX SIEM is running!" -ForegroundColor Green
Write-Host "  ================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  UI:       http://localhost:3000" -ForegroundColor White
Write-Host "  API:      http://localhost:8000" -ForegroundColor White
Write-Host "  API Docs: http://localhost:8000/docs" -ForegroundColor White
Write-Host ""
Write-Host "  Default credentials:" -ForegroundColor White
Write-Host "  Username: admin" -ForegroundColor White
Write-Host "  Password: $adminPass" -ForegroundColor White
Write-Host ""
Write-Host "  Log sources:" -ForegroundColor White
Write-Host "  Syslog UDP:  port 514" -ForegroundColor White
Write-Host "  Syslog TCP:  port 1514" -ForegroundColor White
Write-Host "  HTTP ingest: http://localhost:8514/ingest" -ForegroundColor White
Write-Host ""
Write-Host "  Change your password after first login!" -ForegroundColor Yellow
Write-Host ""
