#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the OrielBroker Windows Service (Named Pipe \\.\pipe\oriel-broker).
.DESCRIPTION
  Run once from an elevated PowerShell. Agents must run as a standard
  non-Administrator user; the broker rejects callers in the Administrators group.
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "$env:ProgramFiles\Oriel\oriel-broker.exe",
    [string]$ServiceName = "OrielBroker",
    [string]$PipeName = "oriel-broker",
    [string]$Account = "NT SERVICE\OrielBroker"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Broker binary not found: $BinaryPath"
}

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    throw "Service '$ServiceName' is already installed."
}

# Dedicated low-privilege virtual service account, no interactive logon.
New-Service -Name $ServiceName `
    -DisplayName "Oriel Secret Broker" `
    -Description "Oriel local secret broker; exposes Named Pipe \\.\pipe\$PipeName." `
    -BinaryPathName "`"$BinaryPath`" --pipe \\.\pipe\$PipeName" `
    -StartupType Automatic `
    -Credential $null

sc.exe config $ServiceName obj= "$Account" password= "" | Out-Null

# Restrict the pipe ACL via service config flag if supported; otherwise the
# broker enforces caller identity on connect.
sc.exe description $ServiceName "Oriel local secret broker (Named Pipe \\.\pipe\$PipeName)" | Out-Null

Start-Service -Name $ServiceName
Write-Host "Installed and started $ServiceName on \\.\pipe\$PipeName"
Write-Host "Agents MUST run as standard users (not Administrators) and never with elevation."
