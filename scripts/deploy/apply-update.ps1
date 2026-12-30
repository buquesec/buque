# 按平台写入的 pending-apply.json 换 jar/前端、重启并做健康检查；失败则回滚
param(
    [Parameter(Mandatory = $true)]
    [string]$RequestFile,
    [int]$WaitBeforeStopSeconds = 3,
    [int]$HealthTimeoutSeconds = 90
)

$ErrorActionPreference = "Stop"

function Write-Result([hashtable]$body) {
    $rf = [string]$script:ResultFile
    if (-not $rf) { return }
    $dir = Split-Path $rf -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json = $body | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($rf, $json, [Text.UTF8Encoding]::new($false))
}

function Get-ListenPid([int]$port) {
    $lines = netstat -ano | Select-String -Pattern (":$port\s") | Select-String "LISTENING"
    foreach ($l in $lines) {
        if ($l.Line -match "\s(\d+)\s*$") {
            return [int]$Matches[1]
        }
    }
    return $null
}

function Stop-Port([int]$port) {
    $listenPid = Get-ListenPid $port
    if ($listenPid) {
        Stop-Process -Id $listenPid -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
}

function Wait-Health([string]$url, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-RestMethod -Uri $url -TimeoutSec 5
            if ($r.status -eq "UP") { return $true }
        } catch { }
        Start-Sleep -Seconds 3
    }
    return $false
}

function Start-Platform([string]$javaHome, [string]$jar, [string]$profile, [string]$storageDir) {
    $java = Join-Path $javaHome "bin\java.exe"
    if (-not (Test-Path $java)) { throw "找不到 java: $java" }
    $wd = Split-Path $jar -Parent
    $arg = @(
        "-Dfile.encoding=UTF-8",
        "-Dsun.jnu.encoding=UTF-8",
        "-Duser.timezone=Asia/Shanghai",
        "-Dspring.profiles.active=$profile",
        "-Dvuln.storage.dir=$storageDir",
        "-jar", $jar
    )
    Start-Process -FilePath $java -ArgumentList $arg -WorkingDirectory $wd -WindowStyle Hidden | Out-Null
}

try {
    if (-not (Test-Path $RequestFile)) { throw "找不到指令文件: $RequestFile" }
    $req = Get-Content -Raw -Path $RequestFile | ConvertFrom-Json
    $script:ResultFile = [string]$req.resultFile
    $packId = $req.packId
    $toVersion = [string]$req.toVersion
    $port = 8080
    if ($req.listenPort) { $port = [int]$req.listenPort }

    Start-Sleep -Seconds $WaitBeforeStopSeconds

    $rollback = [string]$req.rollbackDir
    if ($rollback) { New-Item -ItemType Directory -Path $rollback -Force | Out-Null }

    $jarTarget = [string]$req.jarTarget
    $feTarget = [string]$req.frontendTarget
    if ($jarTarget) {
        $jarDir = Split-Path $jarTarget -Parent
        if (-not (Test-Path $jarDir)) { New-Item -ItemType Directory -Path $jarDir -Force | Out-Null }
        if ((Test-Path $jarTarget) -and $rollback) {
            Copy-Item $jarTarget (Join-Path $rollback "vuln-platform.jar") -Force
        }
    }
    if ($feTarget -and (Test-Path $feTarget) -and $rollback) {
        Copy-Item $feTarget (Join-Path $rollback "dist") -Recurse -Force
    }

    Stop-Port $port

    Copy-Item ([string]$req.jarSource) $jarTarget -Force
    if ($req.frontendSource -and (Test-Path ([string]$req.frontendSource))) {
        if (Test-Path $feTarget) { Remove-Item $feTarget -Recurse -Force }
        New-Item -ItemType Directory -Path $feTarget -Force | Out-Null
        Copy-Item (Join-Path ([string]$req.frontendSource) "*") $feTarget -Recurse -Force
    }

    $profile = "test"
    if ($req.springProfiles) { $profile = [string]$req.springProfiles }
    Start-Platform ([string]$req.javaHome) $jarTarget $profile ([string]$req.storageDir)

    $ok = Wait-Health ([string]$req.healthUrl) $HealthTimeoutSeconds
    if (-not $ok) {
        Stop-Port $port
        if ($rollback -and (Test-Path (Join-Path $rollback "vuln-platform.jar"))) {
            Copy-Item (Join-Path $rollback "vuln-platform.jar") $jarTarget -Force
            $rbDist = Join-Path $rollback "dist"
            if (Test-Path $rbDist) {
                if (Test-Path $feTarget) { Remove-Item $feTarget -Recurse -Force }
                Copy-Item $rbDist $feTarget -Recurse -Force
            }
            Start-Platform ([string]$req.javaHome) $jarTarget $profile ([string]$req.storageDir)
            Wait-Health ([string]$req.healthUrl) $HealthTimeoutSeconds | Out-Null
        }
        Write-Result @{ packId = $packId; ok = $false; toVersion = $toVersion; error = "健康检查失败，已尝试回滚" }
        exit 1
    }

    Write-Result @{ packId = $packId; ok = $true; toVersion = $toVersion; error = $null }
    exit 0
} catch {
    Write-Result @{ packId = $packId; ok = $false; toVersion = $toVersion; error = $_.Exception.Message }
    exit 1
}
