<#
.SYNOPSIS
Быстрый координированный автозапуск AmneziaVPN при входе в Windows без искусственной задержки 25 секунд.

.DESCRIPTION
Использует быстрые вызовы .NET (NetworkInterface и ServiceController без тяжёлого WMI/CIM):
1. Ждёт с шагом 150 мс готовности физического шлюза IPv4 и службы AmneziaVPN-service (на кабеле — ~15 мс).
2. Если при загрузке одновременно активны проводной Ethernet и USB-модем телефона (iPhone),
   даёт до 2.5 с задаче EthernetFirst выставить приоритет Ethernet ниже метрики модема,
   чтобы AmneziaVPN не привязала туннель и маршруты RU Direct к шлюзу iPhone (172.20.10.1).
3. Если в %LOCALAPPDATA%\AmneziaRouteSync накоплен отложенный список deferred-update.json,
   применяет его через -ApplyDeferred (~150 мс) ДО старта GUI/туннеля без разрыва связи.
4. Сразу запускает AmneziaVPN.exe --autostart с обычным пользовательским токеном (RunLevel Limited).
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$AmneziaExe = (Join-Path $env:ProgramFiles 'AmneziaVPN\AmneziaVPN.exe'),
    [string]$StateDir = (Join-Path $env:LOCALAPPDATA 'AmneziaRouteSync'),
    [ValidateRange(1, 30)][int]$MaxWaitSeconds = 12,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.ServiceProcess

function Test-MobileAdapter($Nic, [string]$Gateway) {
    $desc = "$($Nic.Name) $($Nic.Description)"
    if ($desc -match 'Apple Mobile Device|\biPhone\b|\biPad\b|Remote NDIS|\bRNDIS\b|\bUSB\s*NCM\b|\bCDC\s*(NCM|ECM)\b|USB.*Tether|Mobile Ethernet|\bWWAN\b|Mobile Broadband') {
        return $true
    }
    if ($Gateway -eq '172.20.10.1') { return $true }
    return $false
}

function Test-VirtualOrTunnelAdapter($Nic) {
    $type = [string]$Nic.NetworkInterfaceType
    if ($type -in @('Loopback', 'Tunnel', 'Ppp', 'Unknown')) { return $true }
    $desc = "$($Nic.Name) $($Nic.Description)"
    if ($desc -match '(?i)WireGuard|Amnezia|Wintun|Hyper-V|vEthernet|Virtual|VMware|VirtualBox|Bluetooth|WAN Miniport|TAP-Windows') {
        return $true
    }
    return $false
}

function Get-BootNetworkState {
    $wiredReady = $false
    $anyPhysicalReady = $false
    $mobileUpWithGateway = $false
    $wiredIndex = -1
    $mobileIndex = -1

    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if (Test-VirtualOrTunnelAdapter $nic) { continue }
        $props = $null
        try { $props = $nic.GetIPProperties() } catch { continue }
        if (-not $props) { continue }

        $gwList = @($props.GatewayAddresses | Where-Object {
            $_.Address -and $_.Address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and
            $_.Address.IPAddressToString -ne '0.0.0.0'
        })
        if (-not $gwList.Count) { continue }

        $v4Addrs = @($props.UnicastAddresses | Where-Object {
            $_.Address -and $_.Address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and
            $_.Address.IPAddressToString -notmatch '^(127\.|169\.254\.|0\.)'
        })
        if (-not $v4Addrs.Count) { continue }

        $gw = $gwList[0].Address.IPAddressToString
        $anyPhysicalReady = $true
        $v4Props = $null
        try { $v4Props = $props.GetIPv4Properties() } catch { }
        $ifIndex = if ($v4Props) { [int]$v4Props.Index } else { -1 }

        if (Test-MobileAdapter $nic $gw) {
            $mobileUpWithGateway = $true
            $mobileIndex = $ifIndex
        } elseif ([string]$nic.NetworkInterfaceType -notmatch 'Wireless80211') {
            $wiredReady = $true
            $wiredIndex = $ifIndex
        }
    }

    return [pscustomobject]@{
        AnyPhysicalReady = $anyPhysicalReady
        WiredReady = $wiredReady
        MobileConflict = ($wiredReady -and $mobileUpWithGateway)
        WiredIndex = $wiredIndex
        MobileIndex = $mobileIndex
    }
}

function Test-DaemonServiceRunning {
    $svc = Get-Service -Name 'AmneziaVPN-service' -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    return ($svc.Status -eq [ServiceProcess.ServiceControllerStatus]::Running)
}

$currentSessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
$alreadyRunning = @(Get-Process -Name 'AmneziaVPN' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $currentSessionId })
if ($alreadyRunning.Count -gt 0) {
    if ($DryRun) { Write-Output 'AmneziaVPN is already running in this session.' }
    exit 0
}

if (-not (Test-Path -LiteralPath $AmneziaExe -PathType Leaf)) {
    throw "AmneziaVPN executable not found: $AmneziaExe"
}

$deadline = [DateTime]::UtcNow.AddSeconds($MaxWaitSeconds)
$netState = $null
do {
    $daemonOk = Test-DaemonServiceRunning
    $netState = Get-BootNetworkState
    if ($daemonOk -and $netState.AnyPhysicalReady) { break }
    Start-Sleep -Milliseconds 150
} while ([DateTime]::UtcNow -lt $deadline)

# If both wired Ethernet and iPhone USB tethering are active at logon, ensure Ethernet beats iPhone before VPN binds.
if ($netState -and $netState.MobileConflict -and $netState.WiredIndex -gt 0 -and $netState.MobileIndex -gt 0) {
    $conflictDeadline = [DateTime]::UtcNow.AddMilliseconds(2500)
    do {
        $wiredIf = Get-NetIPInterface -InterfaceIndex $netState.WiredIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $mobileIf = Get-NetIPInterface -InterfaceIndex $netState.MobileIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        if ($wiredIf -and $mobileIf -and ([int]$wiredIf.InterfaceMetric -lt [int]$mobileIf.InterfaceMetric)) { break }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $conflictDeadline)
}

# Apply pre-validated deferred RU Direct list before starting VPN (zero reconnect needed).
$deferredPath = Join-Path $StateDir 'deferred-update.json'
$updaterScript = Join-Path $StateDir 'update-amnezia-routes.ps1'
if ((Test-Path -LiteralPath $deferredPath -PathType Leaf) -and (Test-Path -LiteralPath $updaterScript -PathType Leaf)) {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not $DryRun) {
        try {
            & $psExe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File $updaterScript -ApplyDeferred | Out-Null
        } catch { }
    }
}

if ($DryRun) {
    [pscustomobject]@{
        DaemonRunning = (Test-DaemonServiceRunning)
        Network = $netState
        DeferredPending = (Test-Path -LiteralPath $deferredPath -PathType Leaf)
        AmneziaExe = $AmneziaExe
    } | ConvertTo-Json -Depth 5
    exit 0
}

Start-Process -FilePath $AmneziaExe -ArgumentList '--autostart' -WorkingDirectory (Split-Path -Parent $AmneziaExe) -WindowStyle Minimized | Out-Null
