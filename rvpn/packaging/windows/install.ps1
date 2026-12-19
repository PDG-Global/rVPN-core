#Requires -Version 5.1
<#
.SYNOPSIS
  Installs the rVPN client and the rvpn-service background service.
.DESCRIPTION
  Copies rvpn.exe, rvpn-service.exe and wintun.dll into
  C:\Program Files\rvpn, registers rvpn-service with the Service
  Control Manager (auto start, depending on the Base Filtering
  Engine) and starts it. Must run from an elevated terminal.
  Re-running upgrades an existing install.
#>
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "install.ps1 must run from an elevated (Administrator) terminal."
    exit 1
}

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = 'C:\Program Files\rvpn'

foreach ($file in 'rvpn.exe', 'rvpn-service.exe', 'wintun.dll') {
    if (-not (Test-Path (Join-Path $source $file))) {
        Write-Error "$file is missing next to this installer; keep the zip contents together."
        exit 1
    }
}

# Stop the service FIRST: a running rvpn-service.exe is locked, so
# copying over it would fail.
$existing = Get-Service -Name 'rvpn-service' -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "rvpn-service already exists; stopping and replacing it"
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name 'rvpn-service' -Force
    }
}

New-Item -ItemType Directory -Path $dest -Force | Out-Null
foreach ($file in 'rvpn.exe', 'rvpn-service.exe', 'wintun.dll') {
    Copy-Item (Join-Path $source $file) (Join-Path $dest $file) -Force
}
Write-Host "Copied rvpn.exe, rvpn-service.exe and wintun.dll to $dest"

if ($existing) {
    sc.exe delete rvpn-service | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "sc.exe delete failed (exit $LASTEXITCODE)"; exit 1 }
    # sc.exe delete marks the service; it disappears once handles close.
    $deleteDeadline = (Get-Date).AddSeconds(15)
    while ((Get-Service -Name 'rvpn-service' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deleteDeadline) {
        Start-Sleep -Milliseconds 500
    }
    if (Get-Service -Name 'rvpn-service' -ErrorAction SilentlyContinue) {
        Write-Error "rvpn-service is still present after sc.exe delete; close anything holding it and re-run."
        exit 1
    }
}

# New-Service takes the path as a string, not an argv token, so the
# quotes survive Windows PowerShell 5.1 (an unquoted binPath with
# spaces is a privilege-escalation hole).
New-Service -Name 'rvpn-service' -BinaryPathName '"C:\Program Files\rvpn\rvpn-service.exe"' -StartupType Automatic -DependsOn BFE | Out-Null

# Fail loudly if the stored path is anything but the quoted path.
$imagePath = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\rvpn-service' -Name ImagePath).ImagePath
if (-not $imagePath.StartsWith('"')) {
    Write-Error "rvpn-service ImagePath is not quoted: $imagePath"
    exit 1
}

Start-Service -Name 'rvpn-service'
$deadline = (Get-Date).AddSeconds(15)
do {
    Start-Sleep -Milliseconds 500
    $svc = Get-Service -Name 'rvpn-service'
} while ($svc.Status -ne 'Running' -and (Get-Date) -lt $deadline)
if ($svc.Status -ne 'Running') {
    Write-Error "rvpn-service did not reach RUNNING (state: $($svc.Status)). Run 'sc.exe query rvpn-service' for details."
    exit 1
}
Write-Host "rvpn-service is RUNNING. Run the client as Administrator: `"$dest\rvpn.exe`" --config client.toml"
