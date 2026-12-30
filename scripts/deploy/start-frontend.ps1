# 启动 Vue 前端（对接本地 API :8080）
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$npmCache = Join-Path $VULN_DATA_ROOT "npm-cache"
if (-not (Test-Path $npmCache)) {
    New-Item -ItemType Directory -Path $npmCache -Force | Out-Null
}

$frontend = Join-Path $VULN_REPO_ROOT "src\frontend"
Push-Location $frontend
try {
    if (-not (Test-Path "node_modules")) {
        Write-Host "安装依赖（cache=$npmCache）..."
        npm install --cache $npmCache
    }
    Write-Host "前端地址: http://127.0.0.1:5173"
    Write-Host "API 代理: /api -> http://127.0.0.1:8080"
    npm run dev -- --host 127.0.0.1 --port 5173
} finally {
    Pop-Location
}
