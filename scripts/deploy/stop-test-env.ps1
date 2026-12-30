$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$composeFile = Join-Path $PSScriptRoot "docker-compose.yml"
if (Get-Command docker -ErrorAction SilentlyContinue) {
    docker compose -f $composeFile --profile full down
    Write-Host "测试环境已停止"
} else {
    Write-Host "Docker 未安装，无需停止容器"
}
