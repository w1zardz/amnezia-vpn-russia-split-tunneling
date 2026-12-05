<#
.SYNOPSIS
Быстрый координированный автозапуск AmneziaVPN при входе в Windows без искусственной задержки 25 секунд.

.DESCRIPTION
Использует быстрые вызовы .NET (NetworkInterface и ServiceController без тяжёлого WMI/CIM):
1. Ждёт с шагом 150 мс готовности физического шлюза IPv4 и службы AmneziaVPN-service (на кабеле — ~15 мс).
   Если на ПК есть проводной Ethernet, но при холодном старте раньше успел подняться Wi-Fi или USB-модем,
   даёт проводному адаптеру короткое окно (по умолчанию 3 с) завершить DHCP, чтобы VPN не ушёл на Wi-Fi/телефон.
2. Если при загрузке одновременно активны проводной Ethernet и Wi-Fi или USB-модем телефона (iPhone),
   даёт до 2.5 с задаче EthernetFirst выставить суммарную метрику IPv4 (RouteMetric + InterfaceMetric)
   Ethernet строго ниже метрики Wi-Fi и модема, чтобы AmneziaVPN не привязала туннель и маршруты RU Direct
   к шлюзу iPhone (172.20.10.1) или Wi-Fi.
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
    [ValidateRange(0, 10)][int]$WiredGraceSeconds = 3,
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

function Test-WirelessAdapter($Nic) {
    if ([string]$Nic.NetworkInterfaceType -match 'Wireless80211') { return $true }
    $desc = "$($Nic.Name) $($Nic.Description)"
    return ($desc -match '(?i)\bWi-?Fi\b|Wireless|802\.11')
}

function Get-BootNetworkState {
    $wiredAdapterPresent = $false
    $wiredReady = $false
    $wifiReady = $false
    $anyPhysicalReady = $false
    $wiredIndices = New-Object 'System.Collections.Generic.List[int]'
    $wifiIndices = New-Object 'System.Collections.Generic.List[int]'
    $mobileIndices = New-Object 'System.Collections.Generic.List[int]'

    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if (Test-VirtualOrTunnelAdapter $nic) { continue }
        $isMobileByDesc = Test-MobileAdapter $nic ''
        $isWireless = Test-WirelessAdapter $nic
        if (-not $isMobileByDesc -and -not $isWireless -and ([string]$nic.NetworkInterfaceType -match 'Ethernet')) {
            $wiredAdapterPresent = $true
        }
        if ($nic.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) { continue }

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
            if ($ifIndex -gt 0 -and -not $mobileIndices.Contains($ifIndex)) { [void]$mobileIndices.Add($ifIndex) }
        } elseif ($isWireless) {
            $wifiReady = $true
            if ($ifIndex -gt 0 -and -not $wifiIndices.Contains($ifIndex)) { [void]$wifiIndices.Add($ifIndex) }
        } else {
            $wiredReady = $true
            $wiredAdapterPresent = $true
            if ($ifIndex -gt 0 -and -not $wiredIndices.Contains($ifIndex)) { [void]$wiredIndices.Add($ifIndex) }
        }
    }

    $wiredArr = @($wiredIndices.ToArray())
    $wifiArr = @($wifiIndices.ToArray())
    $mobileArr = @($mobileIndices.ToArray())

    return [pscustomobject]@{
        AnyPhysicalReady = $anyPhysicalReady
        WiredAdapterPresent = $wiredAdapterPresent
        WiredReady = $wiredReady
        WifiReady = $wifiReady
        MobileConflict = ($wiredReady -and $mobileArr.Count -gt 0)
        WifiConflict = ($wiredReady -and $wifiArr.Count -gt 0)
        PriorityConflict = ($wiredReady -and ($mobileArr.Count -gt 0 -or $wifiArr.Count -gt 0))
        WiredIndex = $(if ($wiredArr.Count -gt 0) { $wiredArr[0] } else { -1 })
        MobileIndex = $(if ($mobileArr.Count -gt 0) { $mobileArr[0] } else { -1 })
        WiredIndices = $wiredArr
        WifiIndices = $wifiArr
        MobileIndices = $mobileArr
    }
}

function Get-IPv4DefaultTotalMetric([int]$InterfaceIndex) {
    if ($InterfaceIndex -le 0) { return $null }
    $iface = Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (-not $iface) { return $null }
    $routes = @(Get-NetRoute -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    if ($routes.Count -eq 0) { return $null }
    $minRoute = [int](($routes | ForEach-Object { [int]$_.RouteMetric } | Measure-Object -Minimum).Minimum)
    return ([int]$iface.InterfaceMetric + $minRoute)
}

function Test-WiredBeatsCompetitors([int[]]$WiredIndices, [int[]]$CompetitorIndices) {
    $wiredBest = $null
    foreach ($wIdx in @($WiredIndices)) {
        $total = Get-IPv4DefaultTotalMetric $wIdx
        if ($null -ne $total -and ($null -eq $wiredBest -or $total -lt $wiredBest)) {
            $wiredBest = $total
        }
    }
    if ($null -eq $wiredBest) { return $false }
    foreach ($cIdx in @($CompetitorIndices)) {
        $cTotal = Get-IPv4DefaultTotalMetric $cIdx
        if ($null -ne $cTotal -and $wiredBest -ge $cTotal) {
            return $false
        }
    }
    return $true
}

function Test-DaemonServiceRunning {
    $svc = Get-Service -Name 'AmneziaVPN-service' -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    return ($svc.Status -eq [ServiceProcess.ServiceControllerStatus]::Running)
}

# --- entrypoint ----------------------------------------------------------------

$currentSessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
$alreadyRunning = @(Get-Process -Name 'AmneziaVPN' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $currentSessionId })
if ($alreadyRunning.Count -gt 0) {
    if ($DryRun) { Write-Output 'AmneziaVPN is already running in this session.' }
    exit 0
}

if (-not (Test-Path -LiteralPath $AmneziaExe -PathType Leaf)) {
    throw "AmneziaVPN executable not found: $AmneziaExe"
}

$startedAt = [DateTime]::UtcNow
$deadline = $startedAt.AddSeconds($MaxWaitSeconds)
$wiredGraceDeadline = $startedAt.AddSeconds([Math]::Min($MaxWaitSeconds, $WiredGraceSeconds))
$netState = $null
do {
    $daemonOk = Test-DaemonServiceRunning
    $netState = Get-BootNetworkState
    if ($daemonOk -and $netState.WiredReady) { break }
    if ($daemonOk -and $netState.AnyPhysicalReady) {
        if (-not $netState.WiredAdapterPresent -or [DateTime]::UtcNow -ge $wiredGraceDeadline) { break }
    }
    Start-Sleep -Milliseconds 150
} while ([DateTime]::UtcNow -lt $deadline)

# If wired Ethernet is active alongside Wi-Fi or iPhone USB tethering at logon,
# ensure Ethernet's effective IPv4 TotalMetric (RouteMetric + InterfaceMetric) beats all competitors before VPN binds.
if ($netState -and $netState.PriorityConflict -and $netState.WiredIndices.Count -gt 0) {
    $competitors = @($netState.WifiIndices) + @($netState.MobileIndices)
    $conflictDeadline = [DateTime]::UtcNow.AddMilliseconds(2500)
    do {
        if (Test-WiredBeatsCompetitors -WiredIndices $netState.WiredIndices -CompetitorIndices $competitors) { break }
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
