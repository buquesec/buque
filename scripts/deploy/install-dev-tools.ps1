# 将 JDK / Maven 安装到 D:\dev-tools（便携版，不写 C 盘）
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

function Ensure-Dir($path) {
    if (-not (Test-Path $path)) {
        New-Item -ItemType Directory -Path $path -Force | Out-Null
    }
}

function Download-IfMissing($url, $destFile) {
    if ((Test-Path $destFile) -and ((Get-Item $destFile).Length -gt 1MB) -and -not $Force) {
        Write-Host "已存在: $destFile"
        return
    }
    Write-Host "下载: $url"
    if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
        & curl.exe -fL --retry 3 --retry-delay 5 -o $destFile $url
    } else {
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $url -OutFile $destFile -UseBasicParsing -TimeoutSec 600
    }
    if (-not (Test-Path $destFile) -or (Get-Item $destFile).Length -lt 1MB) {
        throw "下载失败或文件过小: $destFile"
    }
}

function Expand-Jdk($zip) {
    $dest = Join-Path $VULN_DEV_ROOT "jdk-17"
    if ((Test-Path (Join-Path $dest "bin\java.exe")) -and -not $Force) {
        Write-Host "JDK 已就绪: $dest"
        return
    }
    $tmp = Join-Path $VULN_DEV_ROOT "downloads\jdk-extract"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    $folder = Get-ChildItem $tmp -Directory | Select-Object -First 1
    if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
    Move-Item $folder.FullName $dest
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

function Expand-Maven($zip) {
    $dest = Join-Path $VULN_DEV_ROOT "maven"
    if ((Test-Path (Join-Path $dest "bin\mvn.cmd")) -and -not $Force) {
        Write-Host "Maven 已就绪: $dest"
        return
    }
    $tmp = Join-Path $VULN_DEV_ROOT "downloads\mvn-extract"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    $folder = Get-ChildItem $tmp -Directory | Where-Object { $_.Name -like "apache-maven-*" } | Select-Object -First 1
    if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
    Move-Item $folder.FullName $dest
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Ensure-Dir $VULN_DEV_ROOT
Ensure-Dir $VULN_DATA_ROOT
Ensure-Dir (Join-Path $VULN_DATA_ROOT "postgres")
Ensure-Dir (Join-Path $VULN_DATA_ROOT "redis")
Ensure-Dir (Join-Path $VULN_DATA_ROOT "rabbitmq")
Ensure-Dir (Join-Path $VULN_DATA_ROOT "elasticsearch")
Ensure-Dir (Join-Path $VULN_DEV_ROOT "downloads")

$jdkZip = Join-Path $VULN_DEV_ROOT "downloads\jdk-17.zip"
$mvnZip = Join-Path $VULN_DEV_ROOT "downloads\maven.zip"

# Eclipse Temurin JDK 17 (Windows x64)
Download-IfMissing "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse?project=jdk" $jdkZip
Expand-Jdk $jdkZip

# Apache Maven 3.9.9
Download-IfMissing "https://archive.apache.org/dist/maven/maven-3/3.9.9/binaries/apache-maven-3.9.9-bin.zip" $mvnZip
Expand-Maven $mvnZip

Write-Host ""
Write-Host "=== 验证安装 ==="
& (Join-Path $JAVA_HOME "bin\java.exe") -version
& (Join-Path $MAVEN_HOME "bin\mvn.cmd") -version
Write-Host ""
Write-Host "开发工具已安装到 D:\dev-tools"
Write-Host "数据目录: D:\vuln-mgmt-data"
