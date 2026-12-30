# Build a full-feature zip: jar + Vue dist + Docker Compose (app + Postgres).
param(
    [string]$Version = "2.0.0",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$repo = Split-Path (Split-Path $here -Parent) -Parent
$outRoot = Join-Path $repo "release"
$stage = Join-Path $outRoot ("buque-" + $Version)

if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage "backend") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage "frontend") -Force | Out-Null

$mvn = Get-Command mvn -ErrorAction SilentlyContinue
if (-not $SkipBuild) {
    if (-not $mvn) { throw "mvn not in PATH. Use scripts/deploy/env.ps1 or install Maven." }
    Push-Location (Join-Path $repo "src\backend")
    try {
        & mvn -DskipTests package
        if ($LASTEXITCODE -ne 0) { throw "mvn package failed" }
    } finally { Pop-Location }

    Push-Location (Join-Path $repo "src\frontend")
    try {
        if (-not (Test-Path "node_modules")) { npm ci }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
    } finally { Pop-Location }
}

$jar = Get-ChildItem (Join-Path $repo "src\backend\vuln-platform\target") -Filter "vuln-platform-*.jar" |
    Where-Object { $_.Name -notlike "*-original.jar" -and $_.Name -notlike "*-sources.jar" } |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $jar) { throw "jar not found; run without -SkipBuild" }

$feDist = Join-Path $repo "src\frontend\dist"
if (-not (Test-Path (Join-Path $feDist "index.html"))) { throw "frontend dist missing; npm run build first" }

Copy-Item $jar.FullName (Join-Path $stage "backend\vuln-platform.jar")
Copy-Item (Join-Path $feDist "*") (Join-Path $stage "frontend") -Recurse -Force
Copy-Item (Join-Path $here "docker-compose.release.yml") (Join-Path $stage "docker-compose.yml")
Copy-Item (Join-Path $here "Dockerfile") (Join-Path $stage "Dockerfile")
Copy-Item (Join-Path $here "dockerignore") (Join-Path $stage ".dockerignore")
Copy-Item (Join-Path $repo "LICENSE") (Join-Path $stage "LICENSE")
Copy-Item (Join-Path $repo "NOTICE") (Join-Path $stage "NOTICE")
Copy-Item (Join-Path $repo ".env.example") (Join-Path $stage ".env.example")
$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText((Join-Path $stage ".env"), "BUQUE_VERSION=$Version`n", $utf8)

$nl = "`r`n"
$readme = @(
    "BuQue / 补阙 $Version",
    "============",
    "",
    "完整功能安装包。许可：Apache License 2.0。完整源码见公开仓。",
    "Windows 和 macOS 用 Docker Desktop。Linux 安装 Docker Engine 和 Compose 插件。",
    "安装包拉起 PostgreSQL（PostgreSQL License）、MinIO 社区版（GNU AGPL-3.0）、SonarQube Community（GNU LGPL-3.0；捆绑分析器另有 SSALv1）。",
    "",
    "产品介绍：",
    "  补阙把扫描结果、手工或 Excel 录入、监管通报放进同一本漏洞账。",
    "  按项目、应用系统、系统模块和代码仓库归集，列表上直接看到扫描地址和分支。",
    "  处置走工单；态势页只看汇总，点指标再进入列表。",
    "",
    "从 0.1.8 升级到 2.0.0：",
    "  1. 漏洞态势改为只读已经算好的统计。一次算好近 7 天、30 天、90 天。还没有这份数时不把 0 当成结果。",
    "  2. 漏洞列表第 1 页仍当场查。没筛选且能看全部时，总数和第 2 页往后的位置用定时结果，可以晚一个周期。",
    "  3. 漏洞信息配置增加页签「统计刷新」，可改态势和列表条数的计算时间。",
    "  4. 平台管理员在人员维护发放调用密钥。页签「人员」「对接系统」。对接方用请求头 X-Api-Key 按项目、应用系统、系统模块或漏洞编号读取漏洞。",
    "  5. 暗色改成近黑底、蓝色强调。登录页去掉渐变。顶栏模块显示短标题：态势、待办、漏洞、资产、系统。",
    "  6. 列表行操作改成固定位置的图标。鼠标放上去显示动作名。当前状态不能做的仍占位，图标是灰的。",
    "  7. 标准处置流程已发布版本里，要审批但没写审批人的流转，升级后补上平台管理员。已经填过的不改。",
    "  8. 左侧菜单默认只显示图标。鼠标放上去是页面全称。侧栏底部可切回文字全称。",
    "  9. 报告、整改清单、工单附件、白名单证明和 Logo 改存对象存储。下载仍从原来的页面走。系统信息配置可看对象存储通不通。",
    "  10. 产品版本定为 2.0.0。许可改为 Apache-2.0。公开仓从本版起提供完整可编译源码。",
    "安装包附带 MinIO 社区版容器，按 GNU AGPL-3.0 提供；应用通过 S3 接口访问，不把 MinIO 代码编进产品。",
    "",
    "Start:",
    "  1. Optional: merge .env.example into .env",
    "  2. Windows:  .\start.ps1",
    "     Linux/macOS:  chmod +x start.sh && ./start.sh",
    "  3. Open http://127.0.0.1:8080",
    "",
    "If image pull fails (Docker Hub timeout): Docker Desktop -> Settings -> Docker Engine,",
    "add a registry-mirrors entry (e.g. https://docker.m.daocloud.io), Apply & Restart, then start again.",
    "",
    "Stop: docker compose down",
    "Data: ./data",
    "",
    "Demo accounts: admin / dev_owner / sec_analyst",
    "Initial password: Vuln@2026 (local only; change in production)",
    "",
    "问题反馈或商务合作微信号：ChinaSafe_Forever",
    "安全漏洞请发邮件：buquesec@163.com"
) -join $nl
[System.IO.File]::WriteAllText((Join-Path $stage "README.txt"), $readme + $nl, $utf8)

$startPs1 = @(
    '$ErrorActionPreference = "Stop"',
    'Set-Location $PSScriptRoot',
    'function Ensure-EnvLine([string]$Name) {',
    '  $path = Join-Path $PSScriptRoot ".env"',
    '  $raw = if (Test-Path $path) { Get-Content $path -Raw } else { "" }',
    '  if ($raw -notmatch "(?m)^$Name=") {',
    '    $bytes = New-Object byte[] 24',
    '    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)',
    '    $val = [Convert]::ToBase64String($bytes).Replace("+","A").Replace("/","B").Replace("=","")',
    '    Add-Content -Path $path -Value "$Name=$val"',
    '    Write-Host "Wrote $Name to .env. Do not share this file."',
    '  }',
    '}',
    'Ensure-EnvLine "VULN_S3_ACCESS_KEY"',
    'Ensure-EnvLine "VULN_S3_SECRET_KEY"',
    'Write-Host "Starting BuQue (postgres + minio + app)..."',
    'docker compose up -d --build',
    'if ($LASTEXITCODE -ne 0) { throw "docker compose failed" }',
    'Write-Host "Open  http://127.0.0.1:8080"',
    'Write-Host "Logs  docker compose logs -f app"',
    'Write-Host "Stop  docker compose down"'
) -join $nl
[System.IO.File]::WriteAllText((Join-Path $stage "start.ps1"), $startPs1 + $nl, $utf8)

$startSh = @(
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    'cd "$(dirname "$0")"',
    'ensure_env_line() {',
    '  local name="$1"',
    '  if ! grep -q "^${name}=" .env 2>/dev/null; then',
    '    local val',
    '    val="$(openssl rand -hex 16)"',
    '    printf "%s=%s\n" "$name" "$val" >> .env',
    '    echo "Wrote ${name} to .env. Do not share this file."',
    '  fi',
    '}',
    'touch .env',
    'ensure_env_line VULN_S3_ACCESS_KEY',
    'ensure_env_line VULN_S3_SECRET_KEY',
    'echo "Starting BuQue (postgres + minio + app)..."',
    'docker compose up -d --build',
    'echo "Open  http://127.0.0.1:8080"',
    'echo "Logs  docker compose logs -f app"',
    'echo "Stop  docker compose down"'
) -join "`n"
[System.IO.File]::WriteAllText((Join-Path $stage "start.sh"), $startSh + "`n", $utf8)

$zip = Join-Path $outRoot ("buque-" + $Version + ".zip")
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip -Force
Write-Host "packed $zip"
