# Seed 4,000,000 mock vulnerabilities for local page-speed testing
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$psql = Join-Path $VULN_DEV_ROOT "pgsql\bin\psql.exe"
if (-not (Test-Path $psql)) {
    throw "psql not found: $psql"
}

$pgData = Join-Path $VULN_DATA_ROOT "pgsql\data"
$pgctl = Join-Path $VULN_DEV_ROOT "pgsql\bin\pg_ctl.exe"
$status = & $pgctl -D $pgData status 2>&1 | Out-String
if ($status -notmatch "server is running") {
    Write-Host "Starting PostgreSQL..."
    & $pgctl -D $pgData -l (Join-Path $VULN_DATA_ROOT "pgsql\postgres.log") start | Out-Null
    Start-Sleep -Seconds 3
}

$sqlFile = Join-Path $PSScriptRoot "seed-vuln-4m.sql"
$env:PGPASSWORD = $env:VULN_PG_PASSWORD
$env:PGCLIENTENCODING = "UTF8"

Write-Host "Seeding ~4,000,000 vulnerabilities (may take several minutes)..."
Write-Host "Target: $($env:VULN_PG_HOST):$($env:VULN_PG_PORT)/$($env:VULN_PG_DB)"
$sw = [System.Diagnostics.Stopwatch]::StartNew()
& $psql `
    -h $env:VULN_PG_HOST `
    -p $env:VULN_PG_PORT `
    -U $env:VULN_PG_USER `
    -d $env:VULN_PG_DB `
    -v ON_ERROR_STOP=1 `
    -c "SET maintenance_work_mem = '512MB'; SET synchronous_commit = off;" `
    -f $sqlFile
if ($LASTEXITCODE -ne 0) {
    throw "psql failed with exit code $LASTEXITCODE"
}
$sw.Stop()
Write-Host ("Done in {0:N1} seconds" -f $sw.Elapsed.TotalSeconds)
