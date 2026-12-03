<#
.SYNOPSIS
  Start/stop/status for the SOC lab VMs, enforcing the "max two VMs" rule and the allowed pairs.

.EXAMPLE
  .\Lab-Control.ps1 -Action Status
  .\Lab-Control.ps1 -Pair P1 -Action Start      # SOC-SIEM (headless) + SOC-WIN
  .\Lab-Control.ps1 -Pair P2 -Action Start      # SOC-SIEM (headless) + SOC-KALI
  .\Lab-Control.ps1 -Pair P3 -Action Start      # SOC-SIEM only
  .\Lab-Control.ps1 -Action Stop -All           # graceful shutdown of everything

.NOTES
  Graceful shutdown uses ACPI power button. SOC-SIEM is stopped last so agents disconnect cleanly.
  Never "Power off" SOC-SIEM unless it is frozen (risk of indexer corruption).
#>
[CmdletBinding()]
param(
  [ValidateSet('P1','P2','P3')][string]$Pair,
  [Parameter(Mandatory)][ValidateSet('Start','Stop','Status')][string]$Action,
  [switch]$All,
  [string]$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
  [int]$MaxCommittedPercent = 85
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $VBoxManage)) { throw "VBoxManage not found at $VBoxManage" }

$Pairs = @{
  'P1' = @('SOC-SIEM','SOC-WIN')
  'P2' = @('SOC-SIEM','SOC-KALI')
  'P3' = @('SOC-SIEM')
}
$Headless = @('SOC-SIEM')

function Get-RunningVMs {
  & $VBoxManage list runningvms | ForEach-Object { if ($_ -match '^"(.+)"') { $Matches[1] } }
}

function Get-MemoryPercent {
  $os = Get-CimInstance Win32_OperatingSystem
  [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
}

function Stop-LabVM([string]$Name, [int]$TimeoutSec = 180) {
  if ((Get-RunningVMs) -notcontains $Name) { Write-Host "  $Name already stopped"; return }
  Write-Host "  Sending ACPI shutdown to $Name ..."
  & $VBoxManage controlvm $Name acpipowerbutton | Out-Null
  $t = 0
  while (((Get-RunningVMs) -contains $Name) -and ($t -lt $TimeoutSec)) { Start-Sleep 5; $t += 5 }
  if ((Get-RunningVMs) -contains $Name) { Write-Warning "$Name did not shut down within $TimeoutSec s. Check its console; do not force power-off SOC-SIEM unless frozen." }
  else { Write-Host "  $Name stopped after ~$t s" }
}

switch ($Action) {
  'Status' {
    $running = @(Get-RunningVMs)
    Write-Host "Running VMs ($($running.Count)): $($running -join ', ')"
    Write-Host "Host memory in use: $(Get-MemoryPercent)%"
    if ($running.Count -gt 2) { Write-Warning "More than two VMs running: this breaks the lab design." }
    if (($running -contains 'SOC-WIN') -and ($running -contains 'SOC-KALI')) { Write-Warning "SOC-WIN and SOC-KALI together is not an allowed pair." }
  }
  'Stop' {
    $targets = if ($All) { @(Get-RunningVMs) } elseif ($Pair) { $Pairs[$Pair] } else { throw "Use -All or -Pair" }
    # agents first, SIEM last
    $ordered = @($targets | Where-Object { $_ -ne 'SOC-SIEM' }) + @($targets | Where-Object { $_ -eq 'SOC-SIEM' })
    foreach ($vm in $ordered) { Stop-LabVM $vm }
  }
  'Start' {
    if (-not $Pair) { throw "Start requires -Pair P1|P2|P3" }
    $wanted = $Pairs[$Pair]
    $running = @(Get-RunningVMs)
    $others = @($running | Where-Object { $wanted -notcontains $_ })
    if ($others.Count -gt 0) { throw "Stop these first (pair rule): $($others -join ', ')" }
    foreach ($vm in $wanted) {
      if ($running -contains $vm) { Write-Host "  $vm already running"; continue }
      $mem = Get-MemoryPercent
      if ($mem -ge $MaxCommittedPercent) { throw "Host memory at $mem% (limit $MaxCommittedPercent%). Close applications before starting $vm." }
      $type = if ($Headless -contains $vm) { 'headless' } else { 'gui' }
      Write-Host "  Starting $vm ($type) - host memory $mem%"
      & $VBoxManage startvm $vm --type $type | Out-Null
      if ($vm -eq 'SOC-SIEM') { Write-Host "  Waiting 90 s for Wazuh services..."; Start-Sleep 90 }
    }
    Write-Host "Done. Host memory now $(Get-MemoryPercent)%. Dashboard: https://192.168.56.10"
  }
}

