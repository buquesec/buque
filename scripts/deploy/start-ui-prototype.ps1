# 启动 UI 原型静态服务
param(
    [int]$Port = 8765
)

$prototypeDir = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) "docs\design\ui\prototype"
if (-not (Test-Path $prototypeDir)) {
    throw "原型目录不存在: $prototypeDir"
}

Write-Host "UI 原型: http://127.0.0.1:$Port"
Push-Location $prototypeDir
try {
    python -m http.server $Port --bind 127.0.0.1
} finally {
    Pop-Location
}
