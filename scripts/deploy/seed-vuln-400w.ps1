# Seed ~4,000,000 mock vulnerabilities (skip if already present unless -Force)
param(
    [switch]$Force,
    [long]$Target = 4000000
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$psql = Join-Path $VULN_DEV_ROOT "pgsql\bin\psql.exe"
if (-not (Test-Path $psql)) {
    throw "psql not found: $psql"
}

$env:PGPASSWORD = $env:VULN_PG_PASSWORD
$env:PGCLIENTENCODING = "UTF8"

function Invoke-Sql([string]$sql) {
    & $psql -h $env:VULN_PG_HOST -p $env:VULN_PG_PORT -U $env:VULN_PG_USER -d $env:VULN_PG_DB -v ON_ERROR_STOP=1 -tAc $sql
}

$mock = [long](Invoke-Sql "SELECT COUNT(*) FROM vulnerability WHERE tool_instance_id='mock-bulk';").Trim()
Write-Host "mock-bulk count = $mock ; target = $Target"

if (-not $Force -and $mock -ge $Target) {
    Write-Host "Already enough rows; ensuring index + ANALYZE"
    Invoke-Sql "CREATE INDEX IF NOT EXISTS idx_vuln_updated_at_desc ON vulnerability (updated_at DESC); ANALYZE vulnerability;" | Out-Null
    exit 0
}

Write-Host "Inserting $Target rows (may take several minutes)..."
$sqlFile = Join-Path $PSScriptRoot "seed-vuln-400w.sql"
if ($Target -ne 4000000) {
    $tmp = Join-Path $VULN_TMP ("seed-vuln-" + $Target + ".sql")
    $raw = Get-Content $sqlFile -Raw -Encoding UTF8
    $raw = $raw.Replace("generate_series(1, 4000000)", "generate_series(1, $Target)")
    [System.IO.File]::WriteAllText($tmp, $raw, [System.Text.UTF8Encoding]::new($false))
    $sqlFile = $tmp
}

$sw = [Diagnostics.Stopwatch]::StartNew()
& $psql -h $env:VULN_PG_HOST -p $env:VULN_PG_PORT -U $env:VULN_PG_USER -d $env:VULN_PG_DB -v ON_ERROR_STOP=1 -f $sqlFile
$sw.Stop()
Write-Host ("Done in {0:n1}s" -f $sw.Elapsed.TotalSeconds)
