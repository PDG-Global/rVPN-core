#Requires -Version 5.1
<#
.SYNOPSIS
  Removes the rVPN client and the rvpn-service background service.
.DESCRIPTION
  Stops and deletes rvpn-service, removes every rVPN filter the
  service installed (rvpn-service.exe --reset-filters works without
  the service running), then deletes C:\Program Files\rvpn. Must run
  from an elevated terminal.
#>
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "uninstall.ps1 must run from an elevated (Administrator) terminal."
    exit 1
}

$dest = 'C:\Program Files\rvpn'

# rvpn.exe holds the tunnel; removing the folder under it would fail
# partway.
if (Get-Process -Name 'rvpn' -ErrorAction SilentlyContinue) {
    Write-Error "rvpn.exe is running; close rVPN first."
    exit 1
}

$svc = Get-Service -Name 'rvpn-service' -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name 'rvpn-service' -Force
    }
    sc.exe delete rvpn-service | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "sc.exe delete failed (exit $LASTEXITCODE)"; exit 1 }
    Write-Host "Removed the rvpn-service service."
} else {
    Write-Host "rvpn-service is not installed."
}

# Recovery step: delete every rVPN filter so nothing is left holding
# the machine offline. This verb works without the service installed.
$reset = Join-Path $dest 'rvpn-service.exe'
if (Test-Path $reset) {
    & $reset --reset-filters
    if ($LASTEXITCODE -ne 0) { Write-Error "rvpn-service.exe --reset-filters failed (exit $LASTEXITCODE)"; exit 1 }
} else {
    Write-Host "rvpn-service.exe not found; rVPN filters were NOT reset. If the machine is stuck offline, run 'rvpn-service.exe --reset-filters' from any copy of the client zip."
}

if (Test-Path $dest) {
    Remove-Item $dest -Recurse -Force
    Write-Host "Removed $dest."
}
Write-Host "rVPN uninstalled."
