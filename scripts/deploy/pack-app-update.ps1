# Pack a signed APP update zip (HMAC-SHA256). Compatible with Windows PowerShell 5.1.
param(
    [Parameter(Mandatory = $true)]
    [string]$JarPath,
    [string]$DistDir = "",
    [Parameter(Mandatory = $true)]
    [string]$ToVersion,
    [string]$FromVersionMin = "",
    [string]$OutFile = "",
    [string]$HmacKey = $env:VULN_UPDATE_HMAC_KEY
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\env.ps1"

if (-not $HmacKey) {
    $HmacKey = "vuln-mgmt-dev-update-key"
    Write-Host "VULN_UPDATE_HMAC_KEY not set; using dev default (override in production)"
}

$jar = (Resolve-Path $JarPath).Path
if (-not (Test-Path $jar)) { throw "jar not found: $JarPath" }

$work = Join-Path $VULN_TMP ("upd-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null
$payloadBackend = Join-Path $work "payload\backend"
New-Item -ItemType Directory -Path $payloadBackend -Force | Out-Null
Copy-Item $jar (Join-Path $payloadBackend "vuln-platform.jar")

if ($DistDir -and (Test-Path $DistDir)) {
    $dest = Join-Path $work "payload\frontend\dist"
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item (Join-Path $DistDir "*") $dest -Recurse -Force
}

function Get-RelUnix([string]$root, [string]$file) {
    $r = (Resolve-Path $root).Path.TrimEnd('\')
    $f = (Resolve-Path $file).Path
    return ($f.Substring($r.Length).TrimStart('\') -replace '\\', '/')
}

function Get-Sha256Lower([string]$file) {
    return (Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLowerInvariant()
}

$files = @()
$hashMap = [ordered]@{}
Get-ChildItem -Path (Join-Path $work "payload") -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = Get-RelUnix $work $_.FullName
    $h = Get-Sha256Lower $_.FullName
    $files += @{ path = $rel; sha256 = $h }
    $hashMap[$rel] = $h
}

$canonicalLines = @(
    "VULNUPD1",
    "kind=APP",
    "toVersion=$ToVersion",
    "fromVersionMin=$FromVersionMin"
)
foreach ($k in ($hashMap.Keys | Sort-Object)) {
    $canonicalLines += "$k=$($hashMap[$k])"
}
$canonical = ($canonicalLines -join "`n") + "`n"

$hmac = New-Object System.Security.Cryptography.HMACSHA256
$hmac.Key = [Text.Encoding]::UTF8.GetBytes($HmacKey)
$sigBytes = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))
$sig = -join ($sigBytes | ForEach-Object { $_.ToString("x2") })
[System.IO.File]::WriteAllText((Join-Path $work "signature.hmac"), $sig, [Text.ASCIIEncoding]::new())

$manifest = [ordered]@{
    format         = "VULNUPD1"
    kind           = "APP"
    toVersion      = $ToVersion
    fromVersionMin = $FromVersionMin
    requireRestart = $true
    files          = $files
}
$manifestJson = $manifest | ConvertTo-Json -Depth 6 -Compress
[System.IO.File]::WriteAllText((Join-Path $work "manifest.json"), $manifestJson, [Text.UTF8Encoding]::new($false))

if (-not $OutFile) {
    $OutFile = Join-Path $VULN_TMP ("vuln-update-" + $ToVersion + ".zip")
}
$OutFile = [System.IO.Path]::GetFullPath($OutFile)
if (Test-Path $OutFile) { Remove-Item $OutFile -Force }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($OutFile, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    Get-ChildItem -Path $work -Recurse -File | ForEach-Object {
        $entry = Get-RelUnix $work $_.FullName
        [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, $_.FullName, $entry, [System.IO.Compression.CompressionLevel]::Optimal)
    }
} finally {
    $zip.Dispose()
}

$fileCount = @($files).Count
Write-Host ("packed " + $OutFile + " toVersion=" + $ToVersion + " files=" + $fileCount)
Remove-Item $work -Recurse -Force
