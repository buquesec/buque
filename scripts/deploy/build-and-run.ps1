# 编译并启动 Spring Boot（test profile）
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

$backendRoot = Join-Path $VULN_REPO_ROOT "src\backend"

if (-not $SkipBuild) {
    Push-Location $backendRoot
    try {
        & (Join-Path $MAVEN_HOME "bin\mvn.cmd") `
            "-Dmaven.repo.local=$VULN_M2_REPO" `
            -DskipTests package
    } finally {
        Pop-Location
    }
}

$jar = Get-ChildItem (Join-Path $backendRoot "vuln-platform\target") -Filter "vuln-platform-*.jar" |
    Where-Object { $_.Name -notlike "*-original.jar" } |
    Select-Object -First 1

if (-not $jar) {
    throw "未找到构建产物，请先运行 install-dev-tools.ps1 并成功 mvn package"
}

$env:SPRING_PROFILES_ACTIVE = "test"
Write-Host "启动 API: http://127.0.0.1:8080"
Write-Host "Swagger: http://127.0.0.1:8080/swagger-ui.html"
& (Join-Path $JAVA_HOME "bin\java.exe") `
    "-Dfile.encoding=UTF-8" `
    "-Dsun.jnu.encoding=UTF-8" `
    "-Duser.timezone=Asia/Shanghai" `
    -jar $jar.FullName
