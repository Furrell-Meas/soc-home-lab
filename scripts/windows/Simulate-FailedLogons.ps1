<#
.SYNOPSIS
  INV-01 Scenario B: generate Windows failed network logons (4625) against a LAB test account, optionally reaching lockout (4740).

.DESCRIPTION
  Authenticates to \\127.0.0.1\IPC$ as -TargetUser with deliberately wrong passwords, producing Security
  event 4625 (logon type 3) on SOC-WIN. With a lockout threshold set (net accounts /lockoutthreshold:5),
  the account locks and 4740 is logged.

  SAFETY: refuses to target the currently logged-on user or built-in Administrator. Run only inside SOC-WIN.

.EXAMPLE
  .\Simulate-FailedLogons.ps1 -TargetUser labuser -Attempts 7 -DelaySeconds 2
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$TargetUser,
  [ValidateRange(1,50)][int]$Attempts = 7,
  [ValidateRange(0,60)][int]$DelaySeconds = 2
)

$ErrorActionPreference = 'Continue'
if ($env:COMPUTERNAME -ne 'SOC-WIN') { throw "This script only runs on SOC-WIN (current: $env:COMPUTERNAME)." }
if ($TargetUser -in @($env:USERNAME, 'Administrator')) { throw "Refusing to target '$TargetUser'. Use a dedicated lab account such as labuser." }
if (-not (Get-LocalUser -Name $TargetUser -ErrorAction SilentlyContinue)) { throw "Local user '$TargetUser' not found. Create it first (Week 1 Step 15)." }

Write-Host "Lockout policy:"; net accounts | Select-String 'Lockout'
$start = (Get-Date).ToUniversalTime().ToString('o')
Write-Host "[$start] START failed-logon simulation against $TargetUser ($Attempts attempts)"

for ($i = 1; $i -le $Attempts; $i++) {
  $bad = "Wrong-$i-" + (Get-Random -Maximum 99999)
  $t = (Get-Date).ToUniversalTime().ToString('o')
  $out = cmd.exe /c "net use \\127.0.0.1\IPC$ /user:$env:COMPUTERNAME\$TargetUser $bad 2>&1"
  Write-Host "[$t] attempt $i -> $(($out | Select-Object -First 1))"
  cmd.exe /c "net use \\127.0.0.1\IPC$ /delete /y >nul 2>&1" | Out-Null
  Start-Sleep -Seconds $DelaySeconds
}

$end = (Get-Date).ToUniversalTime().ToString('o')
Write-Host "[$end] END. Local verification:"
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4740; StartTime=(Get-Date).AddMinutes(-10)} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, @{n='Account';e={ if ($_.Id -eq 4740) { $_.Properties[0].Value } else { $_.Properties[5].Value } }} |
  Format-Table -AutoSize
