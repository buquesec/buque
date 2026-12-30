# Export the full compilable tree for the public Gitee/GitHub remotes.
# Copies from the working tree, skips private history and the exclude list.
param(
    [Parameter(Mandatory = $true)]
    [string]$Dest
)

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$repo = Split-Path (Split-Path $here -Parent) -Parent
$listFile = Join-Path $here "public-source.list"
if (-not (Test-Path $listFile)) { throw "missing $listFile" }

$destRoot = [System.IO.Path]::GetFullPath($Dest)
$repoRoot = [System.IO.Path]::GetFullPath($repo)
if ($destRoot.TrimEnd('\') -eq $repoRoot.TrimEnd('\')) {
    throw "Dest cannot be the private repo itself"
}

$excludes = @()
Get-Content -LiteralPath $listFile -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if (-not $line -or $line.StartsWith("#")) { return }
    $excludes += ($line -replace "\\", "/")
}

function Test-Excluded([string]$rel) {
    $norm = ($rel -replace "\\", "/").TrimStart("/")
    $parts = $norm.Split("/")
    foreach ($part in $parts) {
        if ($part -in @(".git", ".cursor", "node_modules", "target", "dist")) {
            return $true
        }
    }
    foreach ($rule in $excludes) {
        $r = $rule.TrimStart("/")
        if ($r.EndsWith("/")) {
            $dir = $r.TrimEnd("/")
            if ($dir.Contains("*")) {
                # docs/releases/*/ 只排除截图目录，不排除 docs/releases/2.0.0.md
                $under = "^" + [regex]::Escape($dir).Replace("\*", "[^/]*") + "/.+$"
                $folder = "^" + [regex]::Escape($dir).Replace("\*", "[^/]*") + "$"
                if ($norm -match $under) { return $true }
                if ($norm -match $folder -and $norm -notmatch '\.md$') { return $true }
            } elseif ($norm -eq $dir -or $norm.StartsWith($dir + "/")) {
                return $true
            }
        } elseif ($r.Contains("*")) {
            $pattern = "^" + [regex]::Escape($r).Replace("\*", "[^/]*") + "$"
            if ($norm -match $pattern) { return $true }
        } elseif ($norm -eq $r) {
            return $true
        }
    }
    if ($norm -eq ".env" -or $norm.StartsWith(".env.")) {
        if ($norm -ne ".env.example") { return $true }
    }
    # .py 是生成文档和发版的辅助脚本，公开仓只放能编译运行的产品源码
    if ($norm -match '\.(lic|pem|key|py)$') { return $true }
    if ($norm -eq "credentials.json") { return $true }
    return $false
}

if (-not (Test-Path $destRoot)) {
    New-Item -ItemType Directory -Path $destRoot -Force | Out-Null
}

$copied = 0
$skipped = 0
$stack = New-Object System.Collections.Stack
$stack.Push($repoRoot)
while ($stack.Count -gt 0) {
    $current = [string]$stack.Pop()
    Get-ChildItem -LiteralPath $current -Force | ForEach-Object {
        $full = $_.FullName
        $rel = $full.Substring($repoRoot.Length).TrimStart("\", "/")
        if (Test-Excluded $rel) {
            $skipped++
            return
        }
        $target = Join-Path $destRoot ($rel -replace "/", [IO.Path]::DirectorySeparatorChar)
        if ($_.PSIsContainer) {
            if (-not (Test-Path -LiteralPath $target)) {
                New-Item -ItemType Directory -Path $target -Force | Out-Null
            }
            $stack.Push($full)
        } else {
            $parent = Split-Path $target -Parent
            if (-not (Test-Path $parent)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
            Copy-Item -LiteralPath $full -Destination $target -Force
            $copied++
        }
    }
}

Write-Host "done dest=$destRoot copied=$copied skipped=$skipped"
Write-Host "Next: cd into Dest, git init/remote, push to the public repo. Do not copy .git from the private repo."
