# 启动 Docker 中间件（数据卷在 D 盘）
param(
    [ValidateSet("minimal", "full")]
    [string]$Profile = "minimal"
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$composeFile = Join-Path $PSScriptRoot "docker-compose.yml"
$env:VULN_DATA_ROOT = $VULN_DATA_ROOT

if (Get-Command docker -ErrorAction SilentlyContinue) {
    if ($Profile -eq "full") {
        docker compose -f $composeFile --profile full up -d
        Write-Host "已启动 PostgreSQL + Redis + RabbitMQ + Elasticsearch"
    } else {
        docker compose -f $composeFile up -d postgres
        Write-Host "已启动 PostgreSQL (Docker minimal)"
    }

    Write-Host "等待 PostgreSQL 就绪..."
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        $hc = docker inspect --format='{{.State.Health.Status}}' vuln-postgres 2>$null
        if ($hc -eq "healthy") { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if ($ready) {
        Write-Host "PostgreSQL 健康检查通过"
    } else {
        Write-Host "PostgreSQL 可能仍在启动，请稍后检查: docker ps"
    }
} else {
    Write-Host "未检测到 Docker，使用 D 盘便携版 PostgreSQL..."
    & "$PSScriptRoot\install-postgres-portable.ps1"
}
