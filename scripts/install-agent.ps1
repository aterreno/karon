#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs karon-agent (static Windows amd64 binary) and registers a low-impact scheduled task
  to report Windows Server, IIS AppPools, .NET Framework / .NET Core runtimes, and NuGet SBOMs.
.EXAMPLE
  $env:KARON_SERVER_URL="https://karon.internal:8080"
  $env:KARON_APP_NAME="store-pos-gateway"
  $env:KARON_ENV="prod"
  .\install-agent.ps1
#>

$ErrorActionPreference = "Stop"
# Ensure TLS 1.2 on Windows Server 2016/2019 PowerShell 5.1 (defaults to TLS 1.0 which GitHub rejects)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$ServerUrl  = if ($env:KARON_SERVER_URL) { $env:KARON_SERVER_URL } else { "http://localhost:8080" }
$AppName    = if ($env:KARON_APP_NAME)   { $env:KARON_APP_NAME }   else { $env:COMPUTERNAME.ToLower() }
$AppEnv     = if ($env:KARON_ENV)        { $env:KARON_ENV }        else { "prod" }
$Team       = if ($env:KARON_TEAM)       { $env:KARON_TEAM }       else { "windows-platform" }
$ApiKey     = if ($env:KARON_API_KEY)    { $env:KARON_API_KEY }    else { "" }
$ReleaseTag = if ($env:KARON_VERSION)    { $env:KARON_VERSION }    else { "latest" }

$InstallDir = "C:\Program Files\Karon"
$ConfigDir  = "C:\ProgramData\Karon"
$BinPath    = Join-Path $InstallDir "karon-agent.exe"
$ConfigPath = Join-Path $ConfigDir  "agent.yaml"

New-Item -ItemType Directory -Force -Path $InstallDir, $ConfigDir | Out-Null

$DownloadUrl = if ($ReleaseTag -eq "latest") {
  "https://github.com/aterreno/karon/releases/latest/download/karon-agent-windows-amd64.exe"
} else {
  "https://github.com/aterreno/karon/releases/download/$ReleaseTag/karon-agent-windows-amd64.exe"
}

Write-Host "[karon] Downloading $DownloadUrl ..."
Invoke-WebRequest -Uri $DownloadUrl -OutFile $BinPath -UseBasicParsing

$yaml = @"
agent_id: "$($env:COMPUTERNAME.ToLower())"
server_url: "$ServerUrl"
api_key: "$ApiKey"
interval: 15m
app:
  name: "$AppName"
  environment: "$AppEnv"
  team: "$Team"
scan:
  scan_os_packages: true
  scan_served_dirs: true
  use_syft: false
  max_sbom_dirs: 25
"@
Set-Content -Path $ConfigPath -Value $yaml -Encoding UTF8
# Restrict config directory & agent.yaml ACLs so api_key is readable ONLY by SYSTEM and Administrators (never standard Users)
icacls $ConfigDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

Write-Host "[karon] Running read-only dry-run verification..."
& $BinPath --config $ConfigPath --once --dry-run | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "karon-agent dry-run verification failed with exit code $LASTEXITCODE"
}

# Register low-priority Scheduled Task (runs every 15 minutes as SYSTEM read-only)
$TaskName = "KaronDiscoveryAgent"
$Action   = New-ScheduledTaskAction -Execute $BinPath -Argument "--config `"$ConfigPath`" --once"
$Trigger  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -Priority 7
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -User "NT AUTHORITY\SYSTEM" -Force | Out-Null

Write-Host "[karon] Installed cleanly at $BinPath (Scheduled Task '$TaskName' every 15m -> $ServerUrl)"
