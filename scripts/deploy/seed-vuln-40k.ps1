# Seed ~40k mock vulnerabilities into local PostgreSQL (vuln_mgmt)
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$psql = Join-Path $VULN_DEV_ROOT "pgsql\bin\psql.exe"
if (-not (Test-Path $psql)) {
    throw "未找到 psql: $psql ，请先启动便携 PostgreSQL"
}

$sqlFile = Join-Path $PSScriptRoot "seed-vuln-40k.sql"
$env:PGPASSWORD = $env:VULN_PG_PASSWORD
$env:PGCLIENTENCODING = "UTF8"

Write-Host "写入约 4 万条漏洞模拟数据 -> $($env:VULN_PG_HOST):$($env:VULN_PG_PORT)/$($env:VULN_PG_DB) ..."
& $psql `
    -h $env:VULN_PG_HOST `
    -p $env:VULN_PG_PORT `
    -U $env:VULN_PG_USER `
    -d $env:VULN_PG_DB `
    -v ON_ERROR_STOP=1 `
    -f $sqlFile

Write-Host "完成"
