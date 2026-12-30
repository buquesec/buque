# Push the current branch to the private Gitee remote (full source, owner-only).
# Remote name: private
$ErrorActionPreference = "Stop"
Set-Location (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent)

$remote = git remote | Where-Object { $_ -eq "private" }
if (-not $remote) {
    throw "Remote 'private' is not configured. Add it with: git remote add private <gitee-private-repo-url>"
}

$branch = git rev-parse --abbrev-ref HEAD
if ($branch -eq "HEAD") { throw "Detached HEAD. Check out a branch before syncing." }

Write-Host "Pushing $branch to private/master..."
git push -u private HEAD:master
if ($LASTEXITCODE -ne 0) { throw "git push private failed" }
Write-Host "Synced $branch to private/master."
