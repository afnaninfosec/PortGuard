[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RulePrefix = 'PortGuard-managed'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PortInventory {
    $rows = @()

    foreach ($connection in (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) {
        $processName = 'Unknown'
        try { $processName = (Get-Process -Id $connection.OwningProcess -ErrorAction Stop).ProcessName } catch { }
        $address = [string]$connection.LocalAddress
        $isLoopback = $address -in @('127.0.0.1', '::1')
        $rows += [pscustomobject]@{
            Protocol = 'TCP'; Port = [int]$connection.LocalPort; Address = $address
            Process = $processName; PID = [int]$connection.OwningProcess
            Exposure = if ($isLoopback) { 'Loopback only' } else { 'May be reachable from network' }
        }
    }

    foreach ($endpoint in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
        $processName = 'Unknown'
        try { $processName = (Get-Process -Id $endpoint.OwningProcess -ErrorAction Stop).ProcessName } catch { }
        $address = [string]$endpoint.LocalAddress
        $isLoopback = $address -in @('127.0.0.1', '::1')
        $rows += [pscustomobject]@{
            Protocol = 'UDP'; Port = [int]$endpoint.LocalPort; Address = $address
            Process = $processName; PID = [int]$endpoint.OwningProcess
            Exposure = if ($isLoopback) { 'Loopback only' } else { 'May be reachable from network' }
        }
    }

    return @($rows | Sort-Object Protocol, Port, Address, PID -Unique)
}

function Show-PortInventory {
    $rows = @(Get-PortInventory)
    if ($rows.Count -eq 0) {
        Write-Host 'No listening TCP ports or UDP endpoints were found.' -ForegroundColor Green
    } else {
        $rows | Format-Table Protocol, Port, Address, Process, PID, Exposure -AutoSize | Out-Host
    }

    Write-Host "`nFirewall profile status:" -ForegroundColor Cyan
    Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction | Format-Table -AutoSize | Out-Host
    Write-Host 'Exposure is an indicator only. It does not confirm a vulnerability or prove reachability from the internet.' -ForegroundColor Yellow
}

function Set-PortRule {
    param(
        [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port,
        [Parameter(Mandatory)][ValidateSet('TCP', 'UDP')][string]$Protocol,
        [Parameter(Mandatory)][ValidateSet('Allow', 'Block')][string]$Action
    )

    if (-not (Test-IsAdministrator)) {
        throw 'To change firewall rules, close this window and start PowerShell with Run as administrator, then run PortGuard.ps1 again.'
    }

    $ruleName = "$script:RulePrefix-$Protocol-$Port-$Action"
    $opposite = if ($Action -eq 'Allow') { 'Block' } else { 'Allow' }
    $oppositeName = "$script:RulePrefix-$Protocol-$Port-$opposite"

    # Remove only rules created by PortGuard for this exact port and protocol.
    Remove-NetFirewallRule -Name $oppositeName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $ruleName -DisplayName "PortGuard: $Action inbound $Protocol port $Port" `
        -Direction Inbound -Action $Action -Protocol $Protocol -LocalPort $Port -Profile Any | Out-Null

    Write-Host "Added an inbound $Action rule for $Protocol port $Port." -ForegroundColor Green
    Write-Host 'This changes Windows Defender Firewall rules; it does not stop the application listening on the port.'
}

function Read-PortNumber {
    $raw = Read-Host 'Port number (1-65535)'
    $number = 0
    if (-not [int]::TryParse($raw, [ref]$number) -or $number -lt 1 -or $number -gt 65535) {
        Write-Host 'Enter a whole number from 1 to 65535.' -ForegroundColor Red
        return $null
    }
    return $number
}

function Invoke-PortAction {
    param([ValidateSet('Allow', 'Block')][string]$Action)

    $port = Read-PortNumber
    if ($null -eq $port) { return }
    $protocol = (Read-Host 'Protocol: TCP or UDP').Trim().ToUpperInvariant()
    if ($protocol -notin @('TCP', 'UDP')) {
        Write-Host 'Choose TCP or UDP.' -ForegroundColor Red
        return
    }

    $verb = if ($Action -eq 'Allow') { 'open (allow inbound traffic to)' } else { 'close (block inbound traffic to)' }
    $confirmation = Read-Host "Confirm: $verb $protocol port $port? Type YES to continue"
    if ($confirmation -cne 'YES') {
        Write-Host 'No change made.' -ForegroundColor Yellow
        return
    }

    Set-PortRule -Port $port -Protocol $protocol -Action $Action
}

Write-Host 'PortGuard - local listening-port review for Windows' -ForegroundColor Cyan
Write-Host 'Changes are manual and require an elevated PowerShell window.'

while ($true) {
    Write-Host "`n1. Scan listening ports`n2. Close a port (add inbound block rule)`n3. Open a port (add inbound allow rule)`nQ. Quit"
    $choice = (Read-Host 'Choose an option').Trim().ToUpperInvariant()
    try {
        switch ($choice) {
            '1' { Show-PortInventory }
            '2' { Invoke-PortAction -Action Block }
            '3' { Invoke-PortAction -Action Allow }
            'Q' { return }
            default { Write-Host 'Choose 1, 2, 3, or Q.' -ForegroundColor Yellow }
        }
    } catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    }
}
