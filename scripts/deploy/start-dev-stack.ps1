# Local stack: PostgreSQL, Git HTTP, SonarQube, backend, frontend.
# Double-click Desktop "启动漏洞平台.bat". Do not run in Cursor.
param(
    [string]$Action = "start",
    [string]$Service = "app"
)

$ErrorActionPreference = "Continue"

switch -Regex ($Action.Trim().ToLowerInvariant()) {
    '^(stop|end)$' { $Action = "stop"; break }
    '^(restart|reboot)$' { $Action = "restart"; break }
    '^(start|run)$' { $Action = "start"; break }
    default { $Action = "start" }
}

switch -Regex ($Service.Trim().ToLowerInvariant()) {
    '^(all)$' { $Service = "all"; break }
    '^(app|febe|both)$' { $Service = "app"; break }
    '^(backend|be)$' { $Service = "backend"; break }
    '^(frontend|fe)$' { $Service = "frontend"; break }
    '^(sonar)$' { $Service = "sonar"; break }
    '^(git)$' { $Service = "git"; break }
    '^(postgres|pg|db|sql)$' { $Service = "postgres"; break }
    '^(dependency-track|dtrack|dt)$' { $Service = "dependency-track"; break }
    default { $Service = "app" }
}

. "$PSScriptRoot\env.ps1"

$backendDir = Join-Path $VULN_REPO_ROOT "src\backend\vuln-platform"
$sonarBat = Join-Path $VULN_DEV_ROOT "sonarqube\bin\windows-x86-64\StartSonar.bat"
$pgCtl = Join-Path $VULN_DEV_ROOT "pgsql\bin\pg_ctl.exe"
$pgData = Join-Path $VULN_DATA_ROOT "pgsql\data"
$pgLog = Join-Path $VULN_DATA_ROOT "pgsql\postgres.log"
$gitHttpScript = Join-Path $VULN_DATA_ROOT "git-repos\serve-git-http.py"
$gitHttpPort = 8174
$psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"

function Test-Listening([int]$Port) {
    try {
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $iar = $tcp.BeginConnect("127.0.0.1", $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(400, $false)
        if (-not $ok) {
            $tcp.Close()
            return $false
        }
        $tcp.EndConnect($iar)
        $tcp.Close()
        return $true
    } catch {
        return $false
    }
}

function Wait-Port([int]$Port, [int]$Seconds, [string]$Label) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Listening $Port) {
            Write-Host "$Label :$Port ready"
            return $true
        }
        Start-Sleep -Milliseconds 400
    }
    Write-Host "$Label :$Port not listening"
    return $false
}

function Set-WindowTitle([string]$Title) {
    try { $Host.UI.RawUI.WindowTitle = $Title } catch { }
}

function Start-ServiceWindow([string]$Name, [string]$Title) {
    $fileArg = '"{0}"' -f $PSCommandPath
    $line = "-NoExit -NoProfile -ExecutionPolicy Bypass -File $fileArg -Action start -Service $Name"
    Start-Process -FilePath $psExe -ArgumentList $line -WorkingDirectory (Split-Path $PSCommandPath)
    Write-Host "Opened window: $Title"
}

function Resolve-PythonExe {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) {
        return $cmd.Source
    }
    foreach ($p in @(
            (Join-Path $VULN_DEV_ROOT "python\python.exe"),
            "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
            "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
            "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe"
        )) {
        if (Test-Path $p) { return $p }
    }
    return $null
}

function Start-PostgresIfNeeded {
    if (Test-Listening 5432) {
        Write-Host "PostgreSQL :5432 already running"
        return $true
    }
    if (-not (Test-Path $pgCtl) -or -not (Test-Path $pgData)) {
        Write-Host "PostgreSQL not found."
        return $false
    }
    $pidFile = Join-Path $pgData "postmaster.pid"
    if (Test-Path $pidFile) {
        $oldPid = ((Get-Content $pidFile -TotalCount 1 -ErrorAction SilentlyContinue) + "").Trim()
        $alive = $false
        if ($oldPid -match '^\d+$') {
            $alive = [bool](Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue)
        }
        if (-not $alive) {
            Write-Host "Removing stale PostgreSQL pid file"
            Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host "Starting PostgreSQL..."
    Start-Process -FilePath $pgCtl -ArgumentList @("-D", $pgData, "-l", $pgLog, "start", "-W") -WindowStyle Hidden
    if (-not (Wait-Port 5432 20 "PostgreSQL")) {
        Write-Host "PostgreSQL failed. See $pgLog"
        return $false
    }
    return $true
}

function Test-PostgresReady {
    if (Test-Listening 5432) {
        Write-Host "PostgreSQL :5432 already running"
        return $true
    }
    Write-Host "PostgreSQL :5432 not listening. Will not start the database."
    Write-Host "Pick menu: start PostgreSQL only, or start all."
    return $false
}

function Stop-ListenPort([int]$Port, [string]$Label) {
    $conns = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if (-not $conns) {
        Write-Host "$Label :$Port not listening"
        return
    }
    foreach ($c in $conns) {
        $procId = $c.OwningProcess
        if ($procId -le 4) { continue }
        $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        $name = if ($proc) { $proc.ProcessName } else { "?" }
        Write-Host "Stop $Label :$Port PID $procId ($name)"
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    }
}

function Stop-ByCommandLine([string]$Pattern, [string]$Label) {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match $Pattern } |
        ForEach-Object {
            Write-Host "Stop $Label PID $($_.ProcessId)"
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
}

function Stop-Backend {
    Stop-ListenPort 8080 "backend"
    Stop-ByCommandLine "vuln-platform" "backend / Maven"
}

function Stop-Frontend {
    Stop-ListenPort 5173 "frontend"
    Stop-ByCommandLine "vite\.js.*5173|npm-cli\.js run dev" "frontend extra"
}

function Stop-App {
    Stop-Frontend
    Stop-Backend
}

function Stop-DevStack {
    Write-Host "==== Stop vuln platform ===="
    Stop-App
    Stop-ListenPort 9000 "SonarQube"
    Stop-ByCommandLine "dev-tools\\sonarqube\\" "SonarQube / ES"
    Stop-ListenPort 8174 "Git HTTP"
    Stop-ByCommandLine "serve-git-http\.py" "Git HTTP"
    Write-Host "PostgreSQL is left running."
    Write-Host "Done."
}

function Show-AppUrls {
    Write-Host ""
    Write-Host "URLs:"
    Write-Host "  UI         http://127.0.0.1:5173"
    Write-Host "  API        http://127.0.0.1:8080"
    Write-Host "  App login  admin / Vuln@2026"
    Write-Host ""
}

if ($Action -eq "restart") {
    Write-Host "==== Restart $Service ===="
    switch ($Service) {
        "backend" { Stop-Backend }
        "frontend" { Stop-Frontend }
        "app" { Stop-App }
        default { Stop-DevStack }
    }
    Start-Sleep -Seconds 1
    $Action = "start"
}

if ($Action -eq "stop") {
    switch ($Service) {
        "backend" {
            Write-Host "==== Stop backend ===="
            Stop-Backend
        }
        "frontend" {
            Write-Host "==== Stop frontend ===="
            Stop-Frontend
        }
        "app" {
            Write-Host "==== Stop backend + frontend ===="
            Stop-App
        }
        default { Stop-DevStack }
    }
    Write-Host "Done."
    return
}

switch ($Service) {
    "dependency-track" {
        Set-WindowTitle "Dependency-Track :8090"
        $dtStart = "D:\dependency-track\start.ps1"
        if (-not (Test-Path $dtStart)) {
            throw "Dependency-Track not found: $dtStart"
        }
        & $dtStart
        Write-Host "页面  http://127.0.0.1:8090"
        Write-Host "初始账号 admin，第一次登录会要求修改密码"
        break
    }
    "postgres" {
        Set-WindowTitle "VulnPlatform PostgreSQL"
        if (Start-PostgresIfNeeded) {
            Write-Host "PostgreSQL ready at 127.0.0.1:5432"
        }
        break
    }
    "sonar" {
        Set-WindowTitle "VulnPlatform SonarQube :9000"
        if (Test-Listening 9000) {
            Write-Host "SonarQube already running at http://127.0.0.1:9000"
            break
        }
        if (-not (Test-Path $sonarBat)) {
            throw "SonarQube not found: $sonarBat"
        }
        Set-Location (Split-Path $sonarBat -Parent)
        Write-Host "Starting SonarQube (1-2 minutes)..."
        cmd.exe /c "`"$sonarBat`""
        break
    }
    "git" {
        Set-WindowTitle "VulnPlatform Git HTTP :$gitHttpPort"
        if (Test-Listening $gitHttpPort) {
            Write-Host "Git HTTP already running at http://127.0.0.1:$gitHttpPort"
            break
        }
        if (-not (Test-Path $gitHttpScript)) {
            throw "Git HTTP script not found: $gitHttpScript"
        }
        $py = Resolve-PythonExe
        if (-not $py) {
            throw "python not found, cannot start Git HTTP"
        }
        Set-Location (Split-Path $gitHttpScript -Parent)
        Write-Host "Git HTTP: http://127.0.0.1:$gitHttpPort/demo.git"
        Write-Host "user=demo password=Demo@2026"
        & $py $gitHttpScript
        break
    }
    "backend" {
        Set-WindowTitle "VulnPlatform Backend :8080"
        if (Test-Listening 8080) {
            Write-Host "Backend already running at http://127.0.0.1:8080"
            break
        }
        if (-not (Test-PostgresReady)) {
            Write-Host "Backend will not start."
            break
        }
        $env:SPRING_PROFILES_ACTIVE = "test"
        Set-Location $backendDir
        Write-Host "Starting backend: http://127.0.0.1:8080"
        Write-Host "First compile may take about 1 minute. Do not close this window."
        $mvn = Join-Path $MAVEN_HOME "bin\mvn.cmd"
        & $mvn "-Dmaven.repo.local=$VULN_M2_REPO" spring-boot:run
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Backend exit code $LASTEXITCODE"
        }
        break
    }
    "frontend" {
        Set-WindowTitle "VulnPlatform Frontend :5173"
        if (Test-Listening 5173) {
            Write-Host "Frontend already running at http://127.0.0.1:5173"
            break
        }
        & (Join-Path $PSScriptRoot "start-frontend.ps1")
        break
    }
    "app" {
        Set-WindowTitle "VulnPlatform App"
        Write-Host "==== Backend + Frontend (no Sonar / no Git / no DB start) ===="
        Write-Host ""

        $pgOk = Test-PostgresReady

        if (Test-Listening 8080) {
            Write-Host "Backend :8080 already running"
        } elseif (-not $pgOk) {
            Write-Host "Skip backend: PostgreSQL not ready"
        } else {
            Start-ServiceWindow "backend" "Backend :8080"
        }

        if (Test-Listening 5173) {
            Write-Host "Frontend :5173 already running"
        } else {
            Start-ServiceWindow "frontend" "Frontend :5173"
        }

        Show-AppUrls
        Write-Host "Check extra windows: Backend and Frontend."
        Write-Host "Backend first compile takes about 1 minute."
        Write-Host ""
        break
    }
    "all" {
        Set-WindowTitle "VulnPlatform Launcher"
        Write-Host "==== Vuln platform (full) ===="
        Write-Host "Services open in extra windows. Do not close the backend window."
        Write-Host ""

        $pgOk = Start-PostgresIfNeeded
        if (-not $pgOk) {
            Write-Host "WARN: no database, backend will be skipped."
        }

        if (Test-Listening $gitHttpPort) {
            Write-Host "Git HTTP :$gitHttpPort already running"
        } elseif (-not (Test-Path $gitHttpScript)) {
            Write-Host "Git HTTP script missing: $gitHttpScript"
        } else {
            Start-ServiceWindow "git" "Git HTTP :$gitHttpPort"
        }

        if (Test-Listening 9000) {
            Write-Host "SonarQube :9000 already running"
        } elseif (-not (Test-Path $sonarBat)) {
            Write-Host "SonarQube missing: $sonarBat"
        } else {
            Start-ServiceWindow "sonar" "SonarQube :9000"
        }

        if (Test-Listening 8080) {
            Write-Host "Backend :8080 already running"
        } elseif (-not $pgOk) {
            Write-Host "Skip backend: PostgreSQL not ready"
        } else {
            Start-ServiceWindow "backend" "Backend :8080"
        }

        if (Test-Listening 5173) {
            Write-Host "Frontend :5173 already running"
        } else {
            Start-ServiceWindow "frontend" "Frontend :5173"
        }

        Show-AppUrls
        Write-Host "  SonarQube  http://127.0.0.1:9000"
        Write-Host "  Git        http://127.0.0.1:8174/demo.git"
        Write-Host "  Git login  demo / Demo@2026"
        Write-Host ""
        Write-Host "Check extra windows: Backend and Frontend."
        Write-Host "Backend first compile takes about 1 minute."
        Write-Host ""
    }
}
