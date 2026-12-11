# OPEN PORT AUTO-CLOSER - RESCAN EDITION
# Windows PowerShell 5.1 compatible.
# Targets IPv4 0.0.0.0 and 127.0.0.1, plus IPv6 wildcard/loopback/link-local.
# Does NOT target other IPv4 interface addresses.
# Critical Windows processes/services and all svchost hosts are protected.

$ErrorActionPreference = 'Continue'
$MaxPasses = 3
$RescanDelaySeconds = 4
$ProtectedProcessNames = @('System','Idle','Registry','smss','csrss','wininit','winlogon','services','lsass','svchost','SystemSettingsBroker')
$ProtectedServiceNames = @(
 'RpcSs','RpcEptMapper','DcomLaunch','RpcLocator','SamSs','EventLog','Schedule','ProfSvc',
 'PlugPlay','Power','Winmgmt','NlaSvc','Netman','WlanSvc','Dhcp','Dnscache','MpsSvc','BFE',
 'LanmanServer','LanmanWorkstation','CryptSvc','SecurityHealthService','WinDefend','WdNisSvc',
 'CoreMessagingRegistrar',' brokerInfrastructure','StateRepository','gpsvc','Appinfo'
)

function Test-TargetAddress {
 param([string]$Address)
 if ([string]::IsNullOrWhiteSpace($Address)) { return $false }
 if ($Address -eq '0.0.0.0' -or $Address -eq '127.0.0.1') { return $true }
 # IPv6: include wildcard, loopback, link-local and other IPv6 bindings.
 return ($Address.Contains(':'))
}

function Get-TargetEndpoints {
 $items = @()
 try {
  foreach ($c in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
   if (Test-TargetAddress ([string]$c.LocalAddress)) {
    $items += [pscustomobject]@{ Protocol='TCP'; Address=[string]$c.LocalAddress; Port=[int]$c.LocalPort; PID=[int]$c.OwningProcess }
   }
  }
 } catch { Write-Warning "TCP scan issue: $($_.Exception.Message)" }
 try {
  foreach ($u in (Get-NetUDPEndpoint -ErrorAction Stop)) {
   if (Test-TargetAddress ([string]$u.LocalAddress)) {
    $items += [pscustomobject]@{ Protocol='UDP'; Address=[string]$u.LocalAddress; Port=[int]$u.LocalPort; PID=[int]$u.OwningProcess }
   }
  }
 } catch { Write-Warning "UDP scan issue: $($_.Exception.Message)" }
 return @($items | Sort-Object Protocol,Address,Port,PID -Unique)
}

function Get-EndpointKey {
 param($Endpoint)
 return ('{0}|{1}|{2}' -f $Endpoint.Protocol,$Endpoint.Address,$Endpoint.Port)
}

function Get-ProcessLabel {
 param([int]$ProcessId)
 $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
 if (-not $p) { return $null }
 [pscustomobject]@{ Name=[IO.Path]::GetFileNameWithoutExtension([string]$p.Name); CommandLine=[string]$p.CommandLine; ParentProcessId=[int]$p.ParentProcessId }
}

function Show-Endpoints {
 $rows = @(Get-TargetEndpoints)
 if ($rows.Count -eq 0) { Write-Host "`nNo matching endpoints found." -ForegroundColor Green; return }
 $display = foreach ($r in $rows) {
  $p = Get-Process -Id $r.PID -ErrorAction SilentlyContinue
  [pscustomobject]@{ Protocol=$r.Protocol; Address=$r.Address; Port=$r.Port; PID=$r.PID; Process=$(if($p){$p.ProcessName}else{'(not available)'}) }
 }
 $display | Format-Table -AutoSize
}

function Stop-EligibleOwner {
 param([int]$ProcessId)
 if ($ProcessId -le 0) { return }
 $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
 if (-not $proc) { Write-Host "GONE: PID $ProcessId no longer exists." -ForegroundColor DarkGray; return }
 $name = [IO.Path]::GetFileNameWithoutExtension([string]$proc.Name)
 if ($ProtectedProcessNames -contains $name) { Write-Host "PROTECTED: PID $ProcessId ($name) - skipped." -ForegroundColor Yellow; return }

 $services = @(Get-CimInstance Win32_Service -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue)
 if ($name -ieq 'svchost') { Write-Host "PROTECTED: svchost PID $ProcessId - never terminate shared service hosts." -ForegroundColor Yellow; return }
 if ($services.Count -gt 1) { Write-Host "SKIPPED: PID $ProcessId hosts multiple services ($($services.Name -join ', '))." -ForegroundColor Yellow; return }
 if ($services.Count -eq 1) {
  $svc = $services[0]
  if ($ProtectedServiceNames -contains $svc.Name) { Write-Host "PROTECTED SERVICE: $($svc.Name) - skipped." -ForegroundColor Yellow; return }
  if ($svc.StartMode -eq 'Auto' -and $svc.Name -match '^(Win|Wpn|Rpc|Dcom|LSM|Sam|Event|Crypt|BFE|Mps|Dhcp|Dnscache)') {
   Write-Host "REVIEW REQUIRED: service $($svc.Name) is an automatically-started Windows service; skipped." -ForegroundColor Yellow; return
  }
  try { Stop-Service -Name $svc.Name -Force -ErrorAction Stop; Write-Host "STOP REQUESTED: service $($svc.Name) ($($svc.DisplayName))." -ForegroundColor Green }
  catch { Write-Host "FAILED: service $($svc.Name): $($_.Exception.Message)" -ForegroundColor Red }
  return
 }

 try {
  Stop-Process -Id $ProcessId -Force -ErrorAction Stop
  Write-Host "STOPPED: application process $name (PID $ProcessId)." -ForegroundColor Green
 } catch { Write-Host "FAILED: process $name (PID $ProcessId): $($_.Exception.Message)" -ForegroundColor Red }
}

function Invoke-AutoClose {
 $initial = @(Get-TargetEndpoints)
 if ($initial.Count -eq 0) { Write-Host "`nNo matching endpoints to close." -ForegroundColor Green; return }
 Write-Host "`nInitial matching endpoints: $($initial.Count)" -ForegroundColor Cyan
 Show-Endpoints
 Write-Host "`nThe tool will stop eligible application processes and individually identified non-protected services." -ForegroundColor Yellow
 Write-Host "It will rescan up to $MaxPasses passes to identify processes that restart or rebind ports." -ForegroundColor Yellow
 Write-Host "All svchost processes and critical Windows services remain protected." -ForegroundColor Yellow
 $answer = Read-Host "`nType CLOSE to proceed"
 if ($answer -cne 'CLOSE') { Write-Host 'Cancelled. Nothing was stopped.'; return }

 $seenPids = @{}
 $initialKeys = @{}
 foreach ($e in $initial) { $initialKeys[(Get-EndpointKey $e)] = $true }
 $everSeen = @{}
 foreach ($e in $initial) { $everSeen[(Get-EndpointKey $e)] = $true }

 for ($pass=1; $pass -le $MaxPasses; $pass++) {
  Write-Host "`n===== AUTO-CLOSE PASS $pass OF $MaxPasses =====" -ForegroundColor Cyan
  $current = @(Get-TargetEndpoints)
  if ($current.Count -eq 0) { Write-Host 'No matching endpoints remain.' -ForegroundColor Green; break }
  $newOwners = @($current | Select-Object -ExpandProperty PID -Unique | Where-Object { $_ -gt 0 -and -not $seenPids.ContainsKey([string]$_) })
  foreach ($pidValue in $newOwners) {
   $seenPids[[string]$pidValue] = $true
   Stop-EligibleOwner -ProcessId ([int]$pidValue)
  }
  Start-Sleep -Seconds $RescanDelaySeconds
  $after = @(Get-TargetEndpoints)
  foreach ($e in $after) {
   $key = Get-EndpointKey $e
   if ($everSeen.ContainsKey($key) -and $initialKeys.ContainsKey($key)) {
    $oldOwners = @($initial | Where-Object { (Get-EndpointKey $_) -eq $key } | Select-Object -ExpandProperty PID -Unique)
    if ($oldOwners -notcontains $e.PID) { Write-Host "REBOUND: $($e.Protocol) $($e.Address):$($e.Port) now owned by PID $($e.PID) (previous owner: $($oldOwners -join ', '))." -ForegroundColor Magenta }
   }
   $everSeen[$key] = $true
  }
  if ($after.Count -eq 0) { Write-Host 'All targeted bindings are currently released.' -ForegroundColor Green; break }
  if ($pass -lt $MaxPasses) { Write-Host "Still matching: $($after.Count) endpoint rows. Another pass will inspect newly observed owners." -ForegroundColor Yellow }
 }

 Start-Sleep -Seconds 2
 $final = @(Get-TargetEndpoints)
 $finalKeys = @{}; foreach ($e in $final) { $finalKeys[(Get-EndpointKey $e)] = $true }
 $released = @($initialKeys.Keys | Where-Object { -not $finalKeys.ContainsKey($_) }).Count
 Write-Host "`n===== FINAL VERIFICATION =====" -ForegroundColor Cyan
 Write-Host "Initial unique bindings: $($initialKeys.Count)"
 Write-Host "Initial bindings now released: $released"
 Write-Host "Current matching endpoint rows: $($final.Count)"
 if ($final.Count -gt 0) {
  Write-Host "`nSTILL OPEN (protected, failed, or automatically restarted):" -ForegroundColor Red
  $detail = foreach ($e in $final) {
   $p = Get-Process -Id $e.PID -ErrorAction SilentlyContinue
   [pscustomobject]@{ Protocol=$e.Protocol; Address=$e.Address; Port=$e.Port; PID=$e.PID; Process=$(if($p){$p.ProcessName}else{'(unavailable)'}) }
  }
  $detail | Sort-Object Protocol,Port,PID -Unique | Format-Table -AutoSize
 } else { Write-Host 'No targeted matching endpoints remain.' -ForegroundColor Green }
 Write-Host "`nNote: this tool stops endpoint-owning applications/services; it does not create firewall rules or disable services permanently." -ForegroundColor DarkGray
}

# Elevate this process only; the child PowerShell process uses a process-scoped bypass.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
 $quotedScript = '"' + $PSCommandPath + '"'
 Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoLogo -NoProfile -ExecutionPolicy Bypass -File $quotedScript"
 exit
}

Clear-Host
Write-Host 'OPEN PORT AUTO-CLOSER - RESCAN EDITION' -ForegroundColor Cyan
Write-Host 'Targets: 0.0.0.0, 127.0.0.1, and IPv6 addresses.'
Write-Host 'Excludes other IPv4 interface addresses.'
Write-Host 'Critical Windows processes/services and all svchost hosts are protected.'
Write-Host ''
Write-Host '[1] AUTO-CLOSE + RESCAN + VERIFY'
Write-Host '[2] Show current matching ports'
Write-Host '[Q] Quit'
$choice = Read-Host "`nSelect"
switch ($choice.ToUpperInvariant()) { '1' { Invoke-AutoClose }; '2' { Show-Endpoints }; default { } }
Write-Host ''
Read-Host 'Press Enter to exit'
