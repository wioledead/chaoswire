# Fetches official WinDivert 2.2.2-A (x64) binaries into src-tauri/windivert/
# WinDivert is licensed under LGPLv3/GPLv3 (https://reqrypt.org/windivert.html).
$ErrorActionPreference = "Stop"

$version = "2.2.2-A"
$url = "https://reqrypt.org/download/WinDivert-$version.zip"
$dest = Join-Path $PSScriptRoot "..\src-tauri\windivert"
$tmpZip = Join-Path $env:TEMP "WinDivert-$version.zip"
$tmpDir = Join-Path $env:TEMP "WinDivert-$version-extract"

New-Item -ItemType Directory -Force -Path $dest | Out-Null
Write-Host "Downloading WinDivert $version from $url ..."
Invoke-WebRequest -Uri $url -OutFile $tmpZip

if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force

$x64Dir = Get-ChildItem -Path $tmpDir -Recurse -Directory | Where-Object { $_.Name -eq "x64" } | Select-Object -First 1
if (-not $x64Dir) { throw "Could not locate x64 directory in WinDivert archive." }

Copy-Item (Join-Path $x64Dir.FullName "WinDivert.dll") $dest -Force
Copy-Item (Join-Path $x64Dir.FullName "WinDivert64.sys") $dest -Force

Remove-Item $tmpZip -Force -ErrorAction SilentlyContinue
Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "WinDivert installed into $dest"
Get-ChildItem $dest
