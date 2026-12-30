# 便携版 PostgreSQL 16 安装到 D 盘（无 Docker 时使用）
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$pgRoot = Join-Path $VULN_DEV_ROOT "pgsql"
$pgBin = Join-Path $pgRoot "bin"
$pgData = Join-Path $VULN_DATA_ROOT "pgsql\data"
$pgZip = Join-Path $VULN_DEV_ROOT "downloads\pgsql-bin.zip"
$pgUrl = "https://get.enterprisedb.com/postgresql/postgresql-16.8-1-windows-x64-binaries.zip"

function Ensure-Dir($p) {
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
}

Ensure-Dir $VULN_DEV_ROOT
Ensure-Dir (Join-Path $VULN_DEV_ROOT "downloads")
Ensure-Dir (Join-Path $VULN_DATA_ROOT "pgsql")

if (-not ((Test-Path $pgZip) -and ((Get-Item $pgZip).Length -gt 10MB)) -or $Force) {
    Write-Host "下载 PostgreSQL 便携版..."
    curl.exe -fL --retry 3 -o $pgZip $pgUrl
}

if (-not (Test-Path (Join-Path $pgBin "initdb.exe")) -or $Force) {
    Write-Host "解压 PostgreSQL..."
    $tmp = Join-Path $VULN_DEV_ROOT "downloads\pgsql-extract"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    Expand-Archive -Path $pgZip -DestinationPath $tmp -Force
    $folder = Get-ChildItem $tmp -Directory | Select-Object -First 1
    if (Test-Path $pgRoot) { Remove-Item $pgRoot -Recurse -Force }
    Move-Item $folder.FullName $pgRoot
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

$initdb = Join-Path $pgBin "initdb.exe"
$pgctl = Join-Path $pgBin "pg_ctl.exe"
$psql = Join-Path $pgBin "psql.exe"
$createdb = Join-Path $pgBin "createdb.exe"

if (-not (Test-Path (Join-Path $pgData "PG_VERSION")) -or $Force) {
    Write-Host "初始化数据库集群: $pgData"
    if (Test-Path $pgData) { Remove-Item $pgData -Recurse -Force }
    & $initdb -D $pgData -U vuln -E UTF8 --locale=C -A trust
    # 允许本地连接
    $hba = Join-Path $pgData "pg_hba.conf"
    $hbaText = (Get-Content $hba -Raw) -replace 'host\s+all\s+all\s+127\.0\.0\.1/32\s+scram-sha-256', 'host all all 127.0.0.1/32 trust'
    # PostgreSQL rejects UTF-8 BOM in pg_hba.conf on Windows
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($hba, $hbaText, $utf8NoBom)
}

Write-Host "启动 PostgreSQL..."
& $pgctl -D $pgData -l (Join-Path $VULN_DATA_ROOT "pgsql\postgres.log") start | Out-Null
Start-Sleep -Seconds 3

$env:PGHOST = "127.0.0.1"
$env:PGPORT = "5432"
$env:PGUSER = "vuln"

& $psql -d postgres -c "SELECT 1" 2>$null | Out-Null
$dbExists = & $psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='vuln_mgmt'"
if ($dbExists -ne "1") {
    & $createdb vuln_mgmt
    Write-Host "已创建数据库 vuln_mgmt"
}

Write-Host "PostgreSQL 就绪: localhost:5432 / vuln_mgmt (用户 vuln, trust 认证)"
Write-Host "数据目录: $pgData"
