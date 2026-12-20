param([string]$File = (Join-Path $PSScriptRoot 'smoke.ps1'))
$t = $null
$e = $null
[System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$t, [ref]$e) | Out-Null
if ($e.Count -eq 0) { Write-Output 'SYNTAX OK' } else { $e | ForEach-Object { Write-Output $_.Message } }
