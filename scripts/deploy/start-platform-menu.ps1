# Double-click Desktop "启动漏洞平台.bat". Menu stays open in this window.
$ErrorActionPreference = "Continue"
try { $Host.UI.RawUI.WindowTitle = "漏洞平台" } catch { }
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::InputEncoding = [System.Text.Encoding]::UTF8
} catch { }

$stack = Join-Path $PSScriptRoot "start-dev-stack.ps1"
if (-not (Test-Path $stack)) {
    Write-Host "找不到 start-dev-stack.ps1"
    Read-Host "按回车关闭"
    exit 1
}

$options = @{
    "1" = @{ Label = "启动后端";            Hint = "只开 API  http://127.0.0.1:8080"; Action = "start";   Service = "backend" }
    "2" = @{ Label = "启动前端";            Hint = "只开页面  http://127.0.0.1:5173"; Action = "start";   Service = "frontend" }
    "3" = @{ Label = "启动后端 + 前端";     Hint = "日常开发（库需已开）";           Action = "start";   Service = "app" }
    "4" = @{ Label = "重启后端";            Hint = "先停再开后端";                   Action = "restart"; Service = "backend" }
    "5" = @{ Label = "重启前端";            Hint = "先停再开前端";                   Action = "restart"; Service = "frontend" }
    "6" = @{ Label = "重启后端 + 前端";     Hint = "先停再开两端";                   Action = "restart"; Service = "app" }
    "7" = @{ Label = "停止后端 + 前端";     Hint = "不关数据库";                     Action = "stop";    Service = "app" }
    "8" = @{ Label = "全部启动";            Hint = "库 + Git + 后端 + 前端 + Sonar"; Action = "start";   Service = "all" }
    "9" = @{ Label = "全部停止";            Hint = "停以上服务，保留 PostgreSQL";    Action = "stop";    Service = "all" }
    "0" = @{ Label = "只启动 PostgreSQL";   Hint = "数据库 127.0.0.1:5432";          Action = "start";   Service = "postgres" }
    "T" = @{ Label = "启动 Dependency-Track"; Hint = "页面 http://127.0.0.1:8090";   Action = "start";   Service = "dependency-track" }
}

function Show-Menu {
    Clear-Host
    Write-Host ""
    Write-Host "  ======================================"
    Write-Host "    漏洞平台"
    Write-Host "  ======================================"
    Write-Host ""
    Write-Host "  【日常】不启动数据库 / Git / Sonar"
    foreach ($k in @("1", "2", "3", "4", "5", "6", "7")) {
        $o = $options[$k]
        Write-Host ("  {0}  {1,-22} {2}" -f $k, $o.Label, $o.Hint)
    }
    Write-Host ""
    Write-Host "  【全套 / 其它】"
    foreach ($k in @("8", "9", "0", "T")) {
        $o = $options[$k]
        Write-Host ("  {0}  {1,-22} {2}" -f $k, $o.Label, $o.Hint)
    }
    Write-Host ""
    Write-Host "  Q  退出"
    Write-Host "  ======================================"
}

while ($true) {
    Show-Menu
    $pick = (Read-Host "  请输入数字 0-9 或 T 后回车").Trim()
    if ($pick -match '^[Qq]$') {
        break
    }
    if (-not $options.ContainsKey($pick)) {
        Write-Host "  无效选择，请输入 0-9 或 T"
        Start-Sleep -Seconds 1
        continue
    }
    $o = $options[$pick]
    Write-Host ""
    Write-Host ("  已选择：{0} {1}" -f $pick, $o.Label)
    Write-Host ""
    & $stack -Action $o.Action -Service $o.Service
    Write-Host ""
    Read-Host "  按回车返回菜单"
}
