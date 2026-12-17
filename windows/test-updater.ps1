# Regression tests: isolated HKCU key and temporary files; no real VPN changes.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('amnezia-sync-test-' + [Guid]::NewGuid().ToString('N'))
$testRegistry = 'Software\AmneziaRouteSync-Tests\' + [Guid]::NewGuid().ToString('N')
$updater = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'update-amnezia-routes.ps1') -Raw -Encoding UTF8
# Load declarations only, never the entry point that uses the user's settings.
$declarations = $updater.Substring(0, $updater.IndexOf('# --- self-test'))
. ([scriptblock]::Create($declarations)) -StateDir $testRoot
$RegistryConfSubKey = $testRegistry + '\Conf'
$RegistryServersSubKey = $testRegistry + '\Servers'
[IO.Directory]::CreateDirectory($testRoot) | Out-Null

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Assert-Throws([scriptblock]$Action, [string]$Message) {
    $thrown = $false
    try { & $Action } catch { $thrown = $true }
    Assert-True $thrown $Message
}
function Assert-Deferred([scriptblock]$Action, [string]$Message) {
    $failure = $null
    try { & $Action } catch { $failure = $_ }
    Assert-True ($null -ne $failure -and $failure.Exception -is [AmneziaRouteSync.UpdateDeferredException]) $Message
}

# Every privacy-process boundary is mocked, including existing Registry tests.
# These tests must never enumerate or close the user's actual desktop clients.
$script:privacyTable = @()
$script:privacyCloseSignals = 0
$script:privacyCloseMode = 'exit'
$script:privacyHandles = @{}
$script:privacySignalOwnerMutation = $false
$script:privacyOwnerFailure = $false
function Get-PrivacyClientProcessTable { return $script:privacyTable }
function Get-UpdaterProcessId { return 999 }
function Get-UpdaterSessionId { return 7 }
function Get-UpdaterOwnerSid { return 'S-1-5-21-1000' }
function Get-PrivacyProcessOwnerSid($ProcessRow) {
    if ($script:privacyOwnerFailure) { throw [AmneziaRouteSync.UpdateDeferredException]::new('Test owner lookup failed') }
    return $ProcessRow.OwnerSid
}
function Get-PrivacyClientProcessHandle([int]$ProcessId) {
    if (-not $script:privacyHandles.ContainsKey($ProcessId)) { throw 'Test forbids real process handles' }
    if ($script:privacySignalOwnerMutation) {
        foreach ($row in $script:privacyTable) { if ($row.ProcessId -eq $ProcessId) { $row.OwnerSid = 'S-1-5-21-2000' } }
    }
    return $script:privacyHandles[$ProcessId]
}
function New-PrivacyTestRow([int]$Id, [string]$Name, [string]$Image, [string]$Command = '', [int]$Parent = 0,
    [string]$Owner = 'S-1-5-21-1000', [int]$Session = 7) {
    return [pscustomobject]@{ ProcessId=$Id; ParentProcessId=$Parent; Name=$Name; ExecutablePath=$Image; CommandLine=$Command
        OwnerSid=$Owner; SessionId=$Session; CreationDate=[DateTime]'2000-01-01T00:00:00Z' }
}
function New-PrivacyTestHandle([int]$Id, [string]$Image, [bool]$Window = $true) {
    $handle = [pscustomobject]@{ Id=$Id; Path=$Image; HasExited=$false; SessionId=7; StartTime=[DateTime]'2000-01-01T00:00:00Z'
        MainWindowHandle=$(if ($Window) { [IntPtr]1 } else { [IntPtr]::Zero }) }
    $handle | Add-Member ScriptMethod CloseMainWindow {
        $script:privacyCloseSignals++
        if ($script:privacyCloseMode -eq 'ignore') { return $false }
        $script:privacyTable = @($script:privacyTable | Where-Object { $_.ProcessId -notin @(11,12) })
        if ($script:privacyCloseMode -eq 'orphan') {
            foreach ($row in $script:privacyTable) { if ($row.ProcessId -eq 21) { $row.ParentProcessId = 0 } }
        }
        if ($script:privacyCloseMode -eq 'restart') { $script:privacyTable += $script:restartedPrivacyClient }
        return $true
    }
    $handle | Add-Member ScriptMethod Dispose { }
    return $handle
}

try {
    Assert-QtCodec
    # This failed with Object[] instead of Byte[] in Windows PowerShell 5.1.
    $original = @{'example.com' = @('93.184.216.34'); '5.255.0.0/16' = @()}
    Write-RoutingRegistry $original
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegistryConfSubKey, $true)
    try {
        $key.SetValue('untouched', 'sentinel')
        $key.SetValue('killSwitchEnabled', 'false')
    } finally { $key.Dispose() }
    $snapshot = Read-RoutingRegistrySnapshot | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    Write-RoutingRegistry @{'other.example' = @('8.8.8.8')}
    Restore-RoutingRegistrySnapshot $snapshot
    Assert-RoutingRegistry $original
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegistryConfSubKey)
    try { Assert-True ($key.GetValue('untouched') -ceq 'sentinel') 'Rollback changed an unrelated value' } finally { $key.Dispose() }
    Write-Host 'PASS: real registry binary backup/restore'

    $updaterRow = New-PrivacyTestRow 999 'powershell.exe' 'C:\Windows\System32\powershell.exe'
    $privacyFixtureRoot = Join-Path 'C:\Program Files' 'AnthropicClaude'
    $claudeRow = New-PrivacyTestRow 11 'Claude.exe' (Join-Path $privacyFixtureRoot 'Claude.exe')
    $helperRow = New-PrivacyTestRow 12 'chrome_crashpad_handler.exe' (Join-Path $privacyFixtureRoot 'chrome_crashpad_handler.exe') '' 11
    $cliRow = New-PrivacyTestRow 15 'node.exe' 'C:\Program Files\nodejs\node.exe' 'node "C:\Program Files\nodejs\node_modules\@anthropic-ai\claude-code\cli.js"'
    $script:restartedPrivacyClient = New-PrivacyTestRow 13 'ChatGPT.exe' 'C:\Program Files\WindowsApps\OpenAI.ChatGPT_1_x64\ChatGPT.exe'
    foreach ($row in @(
        (New-PrivacyTestRow 20 'node.exe' 'C:\Program Files\nodejs\node.exe' 'node unrelated.js'),
        (New-PrivacyTestRow 21 'python.exe' 'C:\Python\python.exe' 'python unrelated.py')
    )) { Assert-True ($null -eq (Get-PrivacyClientIdentity $row)) 'Generic runtime was classified as a protected client' }
    Assert-True ((Get-PrivacyClientIdentity $cliRow).Kind -eq 'cli') 'Known Claude CLI runtime was missed'
    Assert-True ((Get-PrivacyClientIdentity $helperRow).Kind -eq 'desktop') 'Vendor-path desktop helper was missed'

    $script:privacyTable = @($updaterRow,
        (New-PrivacyTestRow 30 'Claude.exe' $claudeRow.ExecutablePath '' 0 'S-1-5-21-2000'),
        (New-PrivacyTestRow 31 'Claude.exe' $claudeRow.ExecutablePath '' 0 'S-1-5-21-1000' 8))
    Close-PrivacyClients -TimeoutSeconds 0
    Assert-True ($script:privacyCloseSignals -eq 0 -and @(Get-PrivacyClientProcesses).Count -eq 0) 'Another owner or session was targeted'

    $script:privacyHandles[11] = New-PrivacyTestHandle 11 $claudeRow.ExecutablePath
    $script:privacyHandles[12] = New-PrivacyTestHandle 12 $helperRow.ExecutablePath $false
    $script:privacyTable = @($updaterRow, $claudeRow, $helperRow)
    Close-PrivacyClients -TimeoutSeconds 0
    Assert-True ($script:privacyCloseSignals -eq 1 -and @(Get-PrivacyClientProcesses).Count -eq 0) 'Graceful root close did not verify helper exit'

    $script:privacyCloseSignals = 0
    $script:privacyTable = @($updaterRow, $claudeRow)
    $originalPrivacyStart = $script:privacyHandles[11].StartTime
    $script:privacyHandles[11].StartTime = $originalPrivacyStart.AddSeconds(1)
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Same-image PID reuse bypassed signal identity verification'
    Assert-True ($script:privacyCloseSignals -eq 0) 'Reused PID received a close signal'
    $script:privacyHandles[11].StartTime = $originalPrivacyStart
    $script:privacySignalOwnerMutation = $true
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Signal boundary accepted a process whose owner changed'
    Assert-True ($script:privacyCloseSignals -eq 0) 'Foreign owner received a close signal after snapshot'
    $script:privacySignalOwnerMutation = $false
    $claudeRow.OwnerSid = 'S-1-5-21-1000'
    $script:privacyOwnerFailure = $true
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Owner lookup failure did not refuse application'
    Assert-True ($script:privacyCloseSignals -eq 0) 'Unverified owner received a close signal'
    $script:privacyOwnerFailure = $false

    $script:privacyCloseSignals = 0
    $script:privacyTable = @($updaterRow, $claudeRow, $cliRow)
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Console Claude CLI did not block unsafe application'
    Assert-True ($script:privacyCloseSignals -eq 0) 'Desktop was closed before detecting an active Claude CLI'
    $script:privacyTable = @((New-PrivacyTestRow 999 'powershell.exe' 'C:\Windows\System32\powershell.exe' '' 11), $claudeRow)
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Updater running inside Claude closed its own ancestor'
    Assert-True ($script:privacyCloseSignals -eq 0) 'Ancestor protection ran after sending a close signal'

    $openAiRow = New-PrivacyTestRow 40 'ChatGPT.exe' 'C:\Program Files\WindowsApps\OpenAI.Codex_1_x64\app\ChatGPT.exe'
    $openAiCliRow = New-PrivacyTestRow 41 'codex.exe' 'C:\Program Files\OpenAI\Codex\bin\codex.exe' '' 40
    $script:privacyTable = @((New-PrivacyTestRow 999 'powershell.exe' 'C:\Windows\System32\powershell.exe' '' 41), $openAiRow, $openAiCliRow)
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Default mode allowed an active Codex ancestor'
    $KeepCodexOpen = $true
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'KeepCodexOpen alone bypassed reconnect consent'
    $AllowVpnReconnect = $true
    $script:privacyOwnerFailure = $true
    Close-PrivacyClients -TimeoutSeconds 0
    Assert-PrivacyClientsStopped
    $script:privacyOwnerFailure = $false
    Assert-True ($script:privacyCloseSignals -eq 0 -and $script:privacyTable.Count -eq 3) 'Explicit keep-open mode closed Codex or its CLI'
    $script:privacyTable += $claudeRow
    Assert-Deferred { Assert-PrivacyClientsStopped } 'Codex permission also exempted Claude'
    $script:privacyTable = @($updaterRow, (New-PrivacyTestRow 42 'codex.exe' 'C:\Unknown\codex.exe'))
    Assert-Deferred { Assert-PrivacyClientsStopped } 'Codex permission exempted an unverified installation'
    $KeepCodexOpen = $false
    $AllowVpnReconnect = $false
    $script:privacyTable = @($updaterRow, $openAiRow)
    Assert-Deferred { Assert-PrivacyClientsStopped } 'Keep-open consent survived a later ordinary invocation'
    Write-Host 'PASS: explicit Codex keep-open consent, unchanged Claude and default guards'

    $script:privacyTable = @($updaterRow, $claudeRow)
    $script:privacyCloseMode = 'ignore'
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Uncooperative desktop app did not block application'
    $script:privacyCloseMode = 'restart'
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Newly launched client bypassed the post-close check'

    $genericChild = New-PrivacyTestRow 21 'python.exe' 'C:\Python\python.exe' 'python unrelated.py' 11
    $script:privacyTable = @($updaterRow, $claudeRow, $genericChild)
    $script:privacyCloseMode = 'orphan'
    Assert-Deferred { Close-PrivacyClients -TimeoutSeconds 0 } 'Generic child surviving desktop quit bypassed application guard'
    Assert-True ($genericChild.ParentProcessId -eq 0 -and @(Get-PrivacyClientProcesses).Count -eq 1) 'Reparented child identity was forgotten'
    $script:PrivacyClientDescendants = @{}
    $script:PrivacyChildrenLoaded = $false
    Assert-Deferred { Assert-PrivacyClientsStopped } 'Retry forgot a surviving descendant after parent exit'
    Assert-True ($PrivacyClientDescendants[21].created_at -is [string] -and
        $PrivacyClientDescendants[21].created_at -ceq (Get-PrivacyProcessCreatedAt $genericChild)) 'Reloaded descendant timestamp was not normalized to canonical UTC'
    $genericChild.CreationDate = $genericChild.CreationDate.AddSeconds(1)
    Assert-PrivacyClientsStopped
    $script:privacyCloseMode = 'exit'
    Close-PrivacyClients -TimeoutSeconds 0
    Assert-True ($PrivacyClientDescendants.Count -eq 0) 'Reused descendant PID was not pruned'
    Write-TextAtomic $PrivacyChildrenPath '{broken'
    $script:PrivacyChildrenLoaded = $false
    Assert-Throws { Assert-PrivacyClientsStopped } 'Malformed descendant state did not fail closed'
    Write-TextAtomic $PrivacyChildrenPath '{"version":1,"processes":[{"id":21,"created_at":"bad","owner_sid":"S-1-5-21-1000","session_id":7}]}'
    Assert-Throws { Assert-PrivacyClientsStopped } 'Invalid descendant creation identity did not fail closed'
    foreach ($numericCase in @(
        @{id=21.6;session=7}, @{id='21';session=7}, @{id=$true;session=7},
        @{id=[long]2147483648;session=7}, @{id=21;session=7.6},
        @{id=21;session='7'}, @{id=21;session=$true}, @{id=21;session=[long]2147483648}
    )) {
        Write-JsonAtomic $PrivacyChildrenPath @{version=1;processes=@(@{
            id=$numericCase.id;session_id=$numericCase.session;owner_sid='S-1-5-21-1000'
            created_at='2000-01-01T00:00:00.0000000Z'
        })}
        $script:PrivacyChildrenLoaded = $false
        Assert-Throws { Assert-PrivacyClientsStopped } 'Non-integer or out-of-range descendant metadata was coerced'
    }
    Write-TextAtomic $PrivacyChildrenPath '{"version":1,"processes":[{"id":21,"created_at":"2000-01-01T00:00:00.0000000","owner_sid":"S-1-5-21-1000","session_id":7}]}'
    $script:PrivacyChildrenLoaded = $false
    Assert-Throws { Assert-PrivacyClientsStopped } 'Descendant timestamp without timezone did not fail closed'
    Remove-Item -LiteralPath $PrivacyChildrenPath -Force
    $script:PrivacyClientDescendants = @{}
    $script:PrivacyChildrenLoaded = $false
    $script:privacyTable = @()
    $script:privacyCloseMode = 'exit'
    Write-Host 'PASS: vendor identities, owner/session scope, graceful close, CLI refusal, ancestor protection, PID identity and surviving descendant retry'
    $closePrivacyReal = ${function:Close-PrivacyClients}
    $script:privacyCloseAttempts = 0
    function Close-PrivacyClients([int]$TimeoutSeconds = 15) {
        $script:privacyCloseAttempts++
        # Synthetic processes do not need a real-time grace period.
        & $closePrivacyReal -TimeoutSeconds 0
    }

    foreach ($bad in @('bad-.example.com', 'ok.-bad.com', 'a..example.com')) {
        Assert-True (-not (Test-Hostname $bad)) "Invalid hostname accepted: $bad"
    }
    $current = @{'manual.example'=@('8.8.8.8'); 'old.example'=@('9.9.9.9'); 'example.com'=@('93.184.216.34')}
    $desired = Get-DesiredSites $current @('old.example','example.com') @('example.com','5.255.0.0/16') @{'example.com'=@('1.1.1.1')}
    Assert-True ($desired.ContainsKey('manual.example') -and -not $desired.ContainsKey('old.example')) 'Manual/managed merge failed'
    Assert-True ($desired['example.com'][0] -ceq '1.1.1.1') 'DNS rotation kept stale addresses'
    $fallback = Get-DesiredSites $current @('example.com') @('example.com') @{}
    Assert-True ($fallback['example.com'][0] -ceq '93.184.216.34') 'DNS failure discarded existing addresses'
    Assert-True ((@(Get-PublicIPv4Values @('10.0.0.1','127.0.0.1','::1','1.1.1.1')) -join ',') -ceq '1.1.1.1') 'DNS accepted non-public addresses'
    Write-Host 'PASS: DNS rotation, fallback, manual entries, reserved addresses'

    # End-to-end migration from domain keys to a minimal union of actual routes.
    $routeList = [pscustomobject]@{
        Domains = @('inside.example','same.example','adjacent.example','lost.example','snapshot.example','geodns.example','missing.example')
        Cidrs = @('5.255.0.0/16')
        DomainAddresses = @{'snapshot.example'=@('9.9.9.9'); 'geodns.example'=@('5.255.2.1')}
    }
    $routeDns = [pscustomobject]@{
        Addresses = @{'inside.example'=@('5.255.1.1'); 'same.example'=@('1.1.1.0'); 'adjacent.example'=@('1.1.1.0','1.1.1.1'); 'geodns.example'=@('4.4.4.4')}
        PreviousAddresses = @{'lost.example'=@('8.8.8.8'); 'removed.example'=@('4.4.4.4')}
    }
    $oldSites = @{'manual.example'=@('7.7.7.7'); 'lost.example'=@('8.8.4.4'); 'snapshot.example'=@(); 'inside.example'=@('4.4.4.4')}
    $plan = Get-ManagedRoutePlan $routeList $routeDns $oldSites $routeList.Domains
    Assert-True (($plan.Entries -join ',') -ceq '1.1.1.0/31,5.255.0.0/16,8.8.8.8/32,9.9.9.9/32') 'Compaction changed coverage or retained stale/removed DNS'
    Assert-True ($plan.UnresolvedDomainCount -eq 1 -and $plan.RemovedRouteCount -eq 4) 'Compaction accounting failed'
    $migrated = Get-DesiredSites $oldSites $routeList.Domains $plan.Entries
    Assert-True ($migrated.Count -eq 5 -and $migrated['manual.example'][0] -eq '7.7.7.7') 'Migration lost manual settings'
    Assert-True (-not $migrated.ContainsKey('inside.example') -and -not $migrated.ContainsKey('missing.example')) 'Migration left domain keys or empty routes'
    # DNS churn inside a covered prefix no longer restarts the VPN.
    $routeDns.Addresses['inside.example'] = @('5.255.2.2')
    $plan2 = Get-ManagedRoutePlan $routeList $routeDns $migrated $plan.Entries
    Assert-True (Test-SitesEqual $migrated (Get-DesiredSites $migrated $plan.Entries $plan2.Entries)) 'Equivalent DNS coverage changed settings'
    $routeLimit = $MaximumEffectiveRoutes
    $MaximumEffectiveRoutes = 3
    Assert-Throws { Get-ManagedRoutePlan $routeList $routeDns $oldSites $routeList.Domains } 'Effective route budget was not enforced'
    $MaximumEffectiveRoutes = $routeLimit
    # Test both import fields, invalid addresses, and empty-registry fallback.
    $fixtureEntries = @(0..299 | ForEach-Object { @{hostname="5.255.$([int]($_ / 256)).$($_ % 256)/32";ip=''} })
    $fixtureEntries += @{hostname='snapshot.example';ip='1.1.1.1';ips=@('9.9.9.9','10.1.2.3','::1','invalid')}
    $minimumRoutesBefore = $MinimumRoutes
    $MinimumRoutes = 1
    $imported = ConvertFrom-ImportList (ConvertTo-Json -InputObject $fixtureEntries -Depth 5) 'fixture'
    $MinimumRoutes = $minimumRoutesBefore
    Assert-True (($imported.DomainAddresses['snapshot.example'] -join ',') -ceq '1.1.1.1,9.9.9.9') 'Snapshot validation failed'
    $localEntries = @(Get-LocalSubnetEntries)
    foreach ($hostRoute in @('172.20.15.255/32','172.29.239.255/32','192.168.90.255/32','10.42.0.1/32')) {
        $combined = @(Compress-Cidrs @(@($localEntries | ForEach-Object { ConvertTo-Cidr $_ }) + (ConvertTo-Cidr $hostRoute)))
        Assert-True ($combined.Count -eq 3) 'LAN policy missed a subnet created after login'
    }
    $NoLocalSubnets = $true
    Assert-True (@(Get-LocalSubnetEntries).Count -eq 0) 'Private tunnel opt-out failed'
    $NoLocalSubnets = $false
    Write-Host 'PASS: route coverage, migration, DNS churn, snapshots, route budget, stable LAN'

    $originalLookup = ${function:Start-DomainLookup}
    $script:lookupCount = 0
    function Start-DomainLookup([string]$Hostname) {
        $script:lookupCount++
        $completion = New-Object 'System.Threading.Tasks.TaskCompletionSource[System.Net.IPAddress[]]'
        if ($Hostname -eq 'fail.example') {
            $completion.SetException([Exception]::new('DNS failure'))
        } else {
            $completion.SetResult([Net.IPAddress[]]@([Net.IPAddress]::Parse('1.1.1.1'),[Net.IPAddress]::Parse('::1')))
        }
        return ,$completion.Task
    }
    $dns = Resolve-ManagedDomains @('ok.example','fail.example')
    Assert-True ($dns.Addresses.Count -eq 1 -and $dns.Addresses['ok.example'][0] -eq '1.1.1.1') 'DNS resolver result failed'
    Write-JsonAtomic $DnsCachePath $dns.Cache
    $cached = Resolve-ManagedDomains @('fail.example','ok.example')
    Assert-True ($cached.Cached -and $script:lookupCount -eq 2) 'Fresh cache triggered DNS requests'
    $subset = Resolve-ManagedDomains @('ok.example')
    Assert-True ($subset.Cached -and $subset.Addresses.Count -eq 1 -and $script:lookupCount -eq 2) 'Catalog reduction unnecessarily repeated DNS'
    $empty = Resolve-ManagedDomains @()
    Assert-True ($empty.Addresses.Count -eq 0) 'IP-only list needs no DNS'
    # Even multiple failed refreshes keep last-known IPs after domain keys have
    # been removed from Registry. They never count as fresh successful answers.
    Write-JsonAtomic $DnsCachePath ([ordered]@{
        version=1; updated_at=[DateTime]::UtcNow.AddHours(-7).ToString('o')
        domains=@('fail.example'); addresses=@{}; last_known_addresses=@{'fail.example'=@('9.9.9.9')}
    })
    $failedAgain = Resolve-ManagedDomains @('fail.example')
    Assert-True (-not $failedAgain.Cached -and $script:lookupCount -eq 3) 'Expired cache did not attempt a failed refresh'
    Assert-True ($failedAgain.Addresses.Count -eq 0 -and $failedAgain.PreviousAddresses['fail.example'][0] -eq '9.9.9.9') 'Failed refresh lost last-known DNS or marked it fresh'
    Remove-Item -LiteralPath $DnsCachePath -Force
    $script:lookupCount = 0
    function Start-DomainLookup([string]$Hostname) {
        $script:lookupCount++
        $completion = New-Object 'System.Threading.Tasks.TaskCompletionSource[System.Net.IPAddress[]]'
        return ,$completion.Task
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $timedOut = Resolve-ManagedDomains @('a.example','b.example','c.example','d.example') -TimeoutSeconds 1 -Concurrency 2
    Assert-True ($timer.Elapsed.TotalSeconds -lt 3 -and $script:lookupCount -eq 2 -and $timedOut.Addresses.Count -eq 0) 'DNS timeout/concurrency not bounded'
    ${function:Start-DomainLookup} = $originalLookup
    Write-Host 'PASS: DNS cache, timeout and concurrency'

    $up = [Net.NetworkInformation.OperationalStatus]::Up
    Assert-True (Test-AmneziaAdapter ([pscustomobject]@{Name='AmneziaVPN';Description='WireGuard Tunnel';OperationalStatus=$up})) 'Amnezia adapter missed'
    foreach ($name in @('Corporate WireGuard','Wintun Userspace Tunnel','TAP-Windows Adapter V9')) {
        Assert-True (-not (Test-AmneziaAdapter ([pscustomobject]@{Name=$name;Description=$name;OperationalStatus=$up}))) 'Other VPN mistaken for Amnezia'
    }
    $getTunnel = ${function:Get-TunnelService}
    $daemonHandshake = ${function:Test-DaemonHandshake}
    function Test-DaemonHandshake { return $true }
    $adapterUp = ${function:Test-VpnAdapterUp}
    function Get-TunnelService {
        $mockService = [pscustomobject]@{Status=[ServiceProcess.ServiceControllerStatus]::Running}
        $mockService | Add-Member -MemberType ScriptMethod -Name Refresh -Value { }
        return $mockService
    }
    function Test-VpnAdapterUp { return $false }
    Assert-True (-not (Test-TunnelReady)) 'Running service with no adapter reported a restored VPN'
    function Test-VpnAdapterUp { return $true }
    Assert-True (Test-TunnelReady) 'Running tunnel and adapter not ready'
    function Test-DaemonHandshake { return $false }
    Assert-True (-not (Test-TunnelReady)) 'Interface without handshake reported a ready VPN'
    ${function:Test-DaemonHandshake} = $daemonHandshake
    ${function:Get-TunnelService} = $getTunnel
    ${function:Test-VpnAdapterUp} = $adapterUp
    Write-Host 'PASS: adapter ownership'

    # The daemon deletes the temporary WireGuard service while SCM callers may
    # still hold a ServiceController. Only ERROR_SERVICE_DOES_NOT_EXIST is benign.
    $raceGetTunnel = ${function:Get-TunnelService}
    $raceService = [pscustomobject]@{ Status=[ServiceProcess.ServiceControllerStatus]::Stopped }
    $raceService | Add-Member ScriptMethod Refresh {
        throw [InvalidOperationException]::new('Service was deleted', [ComponentModel.Win32Exception]::new(1060))
    }
    $raceService | Add-Member ScriptMethod WaitForStatus {
        param($status, $timeout)
        throw [InvalidOperationException]::new('Service was deleted', [ComponentModel.Win32Exception]::new(1060))
    }
    function Get-TunnelService { return $raceService }
    Assert-True (-not (Test-TunnelServiceRunning)) 'Deleted tunnel service reported running'
    Assert-True (-not (Test-TunnelReady)) 'Deleted tunnel service reported ready'
    Assert-True (Stop-ServiceHard $raceService) 'Deleted service was not considered stopped'
    Assert-True (Wait-ServiceStatus $raceService ([ServiceProcess.ServiceControllerStatus]::Stopped) 1) 'Deletion during stop wait failed'
    Assert-True (-not (Wait-ServiceStatus $raceService ([ServiceProcess.ServiceControllerStatus]::Running) 1)) 'Deleted service was considered started'
    $raceService | Add-Member ScriptMethod Refresh {
        throw [InvalidOperationException]::new('Access denied', [ComponentModel.Win32Exception]::new(5))
    } -Force
    Assert-Throws { Test-TunnelServiceRunning } 'Service access denial was hidden'
    ${function:Get-TunnelService} = $raceGetTunnel
    Write-Host 'PASS: temporary tunnel service deletion race'

    $raceDisconnect = ${function:Request-AmneziaDisconnect}
    $raceRunning = ${function:Test-TunnelRunning}
    $script:disconnectRequests = 0
    $script:raceTunnelRunning = $true
    function Request-AmneziaDisconnect {
        $script:disconnectRequests++
        $script:raceTunnelRunning = $false
        return $true
    }
    function Test-TunnelRunning { return $script:raceTunnelRunning }
    function Get-TunnelService { throw 'SCM was used after the daemon already disconnected' }
    Assert-Deferred { Stop-AmneziaTunnel } 'Low-level tunnel stop bypassed explicit permission'
    Assert-True ($script:disconnectRequests -eq 0 -and $script:raceTunnelRunning) 'Blocked tunnel stop sent a disconnect request'
    $AllowVpnReconnect = $true
    Stop-AmneziaTunnel
    Assert-True ($script:disconnectRequests -eq 1) 'Daemon cleanup was not requested'
    ${function:Get-TunnelService} = $raceGetTunnel
    ${function:Request-AmneziaDisconnect} = $raceDisconnect
    ${function:Test-TunnelRunning} = $raceRunning
    $AllowVpnReconnect = $false
    Write-Host 'PASS: disconnect cleans daemon state before stopping services'

    # A GUI that appears after an offline snapshot cannot receive even a close
    # signal from the lower stop boundary without the one-time opt-in.
    $guardGetGui = ${function:Get-GuiProcesses}
    $script:guiCloseSignals = 0
    $guardProcess = [pscustomobject]@{}
    $guardProcess | Add-Member ScriptMethod CloseMainWindow { $script:guiCloseSignals++; return $true }
    $guardProcess | Add-Member ScriptMethod Kill { $script:guiCloseSignals++ }
    function Get-GuiProcesses { return $guardProcess }
    Assert-Deferred { Stop-AmneziaGui } 'Newly started GUI bypassed the low-level restart guard'
    Assert-True ($script:guiCloseSignals -eq 0) 'GUI close/kill signal preceded the permission check'
    $AllowVpnReconnect = $true
    $script:privacyTable = @($updaterRow, $claudeRow)
    Assert-Deferred { Stop-AmneziaGui } 'Newly launched privacy client bypassed the lower GUI-stop check'
    Assert-True ($script:guiCloseSignals -eq 0) 'VPN GUI received a close signal while a privacy client was active'
    $script:privacyTable = @()
    $AllowVpnReconnect = $false
    ${function:Get-GuiProcesses} = $guardGetGui
    Write-Host 'PASS: low-level GUI/tunnel stop boundaries require explicit permission'

    # All process/service functions below are mocks. Transactions still exercise
    # the real codec, temporary HKCU data, journal, and managed-entry files.
    $restoreSession = ${function:Restore-AmneziaSession}
    $getSession = ${function:Get-AmneziaSession}
    function Test-GuiRunning { return $false }
    function Test-TunnelRunning { return $false }
    function Test-Elevated { return $true }
    function Stop-AmneziaGui {
        Assert-True (@(Get-PrivacyClientProcesses).Count -eq 0) 'VPN was stopped before privacy clients exited'
        $script:stops++
    }
    function Stop-AmneziaTunnel { }
    function Start-AmneziaDaemon { }
    $script:stops = 0
    $serverKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($RegistryServersSubKey)
    try { $serverKey.SetValue('defaultServerIndex', 3); $serverKey.SetValue('defaultServerId', 'new-id') } finally { $serverKey.Dispose() }
    $session = Get-AmneziaSession
    Assert-True ($session.ServerIndex -eq -1) 'Stale legacy server index trusted'
    $ServerIndex = 2
    Assert-True ((Get-AmneziaSession).ServerIndex -eq 2) 'Explicit server index ignored'
    $ServerIndex = -1

    function Get-AmneziaSession { return [pscustomobject]@{GuiRunning=$true;Connected=$true;AutoConnect=$true;ServerIndex=-1} }
    $script:restoreFails = $true
    function Restore-AmneziaSession($Session, [string]$ExePath) {
        if ($script:restoreFails) { throw 'Simulated reconnect failure' }
    }
    Write-JsonAtomic $ManagedPath @('example.com','5.255.0.0/16')
    $AllowVpnReconnect = $true
    $script:privacyTable = @($updaterRow, $claudeRow, $helperRow)
    $script:privacyCloseSignals = 0
    Assert-Throws { Invoke-RoutingTransaction @('example.com','5.255.0.0/16') 'mock.exe' @{'example.com'=@('1.1.1.1')} } 'Reconnect failure reported success'
    Assert-True ($script:privacyCloseSignals -eq 1 -and @(Get-PrivacyClientProcesses).Count -eq 0) 'Actual application did not close desktop root/helpers before stopping VPN'
    Assert-True ((Read-JsonFile $JournalPath).phase -ceq 'restoring') 'Reconnect failure lost committed journal'
    $script:restoreFails = $false
    Restore-PendingTransaction 'mock.exe'
    Assert-True (-not (Test-Path -LiteralPath $JournalPath)) 'Recovery left a completed journal'
    Assert-True ((Read-ExceptSites)['example.com'][0] -ceq '1.1.1.1') 'Recovery rolled back a committed update'
    $stopsBefore = $script:stops
    $privacyCloseBefore = $script:privacyCloseAttempts
    $unchanged = Invoke-RoutingTransaction @('example.com','5.255.0.0/16') 'mock.exe' @{'example.com'=@('1.1.1.1')}
    Assert-True (-not $unchanged.Changed -and $script:stops -eq $stopsBefore) 'Unchanged list restarted VPN'
    Assert-True ($script:privacyCloseAttempts -eq $privacyCloseBefore) 'Unchanged list attempted to close desktop clients'
    Write-Host 'PASS: reconnect failure, crash recovery, no-op update'

    $script:privacyTable = @($updaterRow, $claudeRow, $genericChild)
    $genericChild.ParentProcessId = 11
    $script:privacyCloseMode = 'orphan'
    $orphanSites = Read-ExceptSites
    $orphanManaged = Get-Content -LiteralPath $ManagedPath -Raw
    $orphanStops = $script:stops
    Assert-Deferred { Invoke-RoutingTransaction @('new.example') 'mock.exe' } 'Application accepted a generic descendant surviving root quit'
    Assert-True ($script:stops -eq $orphanStops -and (Test-SitesEqual $orphanSites (Read-ExceptSites))) 'Surviving generic child allowed VPN stop or Registry write'
    Assert-True ((Get-Content -LiteralPath $ManagedPath -Raw) -ceq $orphanManaged -and
        -not (Test-Path -LiteralPath $JournalPath)) 'Surviving generic child changed ownership or transaction journal'
    $script:privacyTable = @()
    $script:privacyCloseMode = 'exit'
    Close-PrivacyClients -TimeoutSeconds 0
    $privacyCloseBefore = $script:privacyCloseAttempts

    # Every KillSwitch value must stop the transaction BEFORE closing the
    # GUI, disconnecting, writing settings, or creating a recovery journal.
    $AllowVpnReconnect = $false
    $protectedSites = Read-ExceptSites
    $protectedManaged = (Get-Content -LiteralPath $ManagedPath -Raw)
    foreach ($killSwitchValue in @('true', 'false', '0', 'unknown')) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegistryConfSubKey, $true)
        try { $key.SetValue('killSwitchEnabled', $killSwitchValue) } finally { $key.Dispose() }
        Assert-Deferred { Invoke-RoutingTransaction @('new.example') 'mock.exe' } "$killSwitchValue allowed an automatic reconnect"
        Assert-True ($script:stops -eq $stopsBefore) "$killSwitchValue restart guard ran after stopping the GUI"
        Assert-True (Test-SitesEqual $protectedSites (Read-ExceptSites)) "$killSwitchValue restart guard changed routes"
        Assert-True ((Get-Content -LiteralPath $ManagedPath -Raw) -ceq $protectedManaged) "$killSwitchValue restart guard changed managed ownership"
        Assert-True (-not (Test-Path -LiteralPath $JournalPath)) "$killSwitchValue restart guard created a transaction"
        Assert-True ($script:privacyCloseAttempts -eq $privacyCloseBefore) "$killSwitchValue deferred check attempted to close desktop clients"
    }
    $protectedNoOp = Invoke-RoutingTransaction @('example.com','5.255.0.0/16') 'mock.exe' @{'example.com'=@('1.1.1.1')}
    Assert-True (-not $protectedNoOp.Changed -and $script:stops -eq $stopsBefore) 'KillSwitch blocked or restarted a no-op update'

    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegistryConfSubKey, $true)
    try { $key.DeleteValue('killSwitchEnabled') } finally { $key.Dispose() }
    Assert-Throws { Assert-SafeAmneziaRestart (Get-AmneziaSession) } 'Missing KillSwitch setting permitted a disconnect'
    Assert-Throws { Assert-SafeAmneziaRestart ([pscustomobject]@{GuiRunning=$true;Connected=$false}) } 'Running GUI without a tunnel bypassed the restart guard'
    Assert-Throws { Assert-SafeAmneziaRestart ([pscustomobject]@{GuiRunning=$false;Connected=$true}) } 'Running tunnel without a GUI bypassed the restart guard'
    Assert-SafeAmneziaRestart ([pscustomobject]@{GuiRunning=$false;Connected=$false})
    $AllowVpnReconnect = $true
    Assert-SafeAmneziaRestart (Get-AmneziaSession)
    $AllowVpnReconnect = $false

    # A legacy writing journal cannot bypass the guard. A restoring journal
    # only brings the VPN back, so it must still recover without a restart opt-in.
    $protectedBackup = Join-Path $testRoot 'protected-routing-backup.json'
    Write-JsonAtomic $protectedBackup (Read-RoutingRegistrySnapshot)
    $protectedJournal = [ordered]@{
        version=1; phase='writing'; session=(ConvertTo-SessionDocument (Get-AmneziaSession))
        backup=$protectedBackup; previous_managed=@('example.com','5.255.0.0/16')
    }
    Write-JsonAtomic $JournalPath $protectedJournal
    Assert-Throws { Restore-PendingTransaction 'mock.exe' } 'Legacy rollback disconnected a protected VPN'
    Assert-True ($script:stops -eq $stopsBefore -and (Read-JsonFile $JournalPath).phase -eq 'writing') 'Blocked rollback changed the session or journal'
    $privacyRecoverySession = ${function:Get-AmneziaSession}
    function Get-AmneziaSession { return [pscustomobject]@{GuiRunning=$false;Connected=$false;AutoConnect=$false;ServerIndex=-1} }
    $script:privacyTable = @($updaterRow, $cliRow)
    $privacyRecoverySites = Read-ExceptSites
    Assert-Deferred { Restore-PendingTransaction 'mock.exe' } 'Partial-write recovery bypassed the active Claude CLI guard'
    Assert-True ($script:stops -eq $stopsBefore -and (Read-JsonFile $JournalPath).phase -eq 'writing') 'Active CLI recovery stopped VPN or lost its journal'
    Assert-True (Test-SitesEqual $privacyRecoverySites (Read-ExceptSites)) 'Active CLI recovery wrote Registry before client exit'
    $script:privacyTable = @()
    ${function:Get-AmneziaSession} = $privacyRecoverySession
    $protectedJournal.phase = 'restoring'
    Write-JsonAtomic $JournalPath $protectedJournal
    Restore-PendingTransaction 'mock.exe'
    Assert-True (-not (Test-Path -LiteralPath $JournalPath)) 'KillSwitch prevented restoring connectivity'
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegistryConfSubKey, $true)
    try { $key.SetValue('killSwitchEnabled', 'false') } finally { $key.Dispose() }
    Write-Host 'PASS: every live session blocks automatic disconnect regardless of KillSwitch; no-op and reconnect-only recovery remain allowed'

    # The session is offline at preflight, then starts while the first journal is
    # being saved. No stale snapshot may authorize stops or a registry write.
    $guardGetSession = ${function:Get-AmneziaSession}
    $guardWriteJson = ${function:Write-JsonAtomic}
    $script:lateGuiRunning = $false
    $script:lateTunnelRunning = $false
    function Get-AmneziaSession { return [pscustomobject]@{GuiRunning=$false;Connected=$false;AutoConnect=$false;ServerIndex=-1} }
    function Test-GuiRunning { return $script:lateGuiRunning }
    function Test-TunnelRunning { return $script:lateTunnelRunning }
    function Write-JsonAtomic([string]$Path, $Value) {
        & $guardWriteJson $Path $Value
        if ($Path -ceq $JournalPath -and $Value.phase -eq 'stopping') {
            if ($script:lateArrival -eq 'gui') { $script:lateGuiRunning = $true }
            else { $script:lateTunnelRunning = $true }
        }
    }
    foreach ($lateArrival in @('gui', 'tunnel')) {
        $script:lateArrival = $lateArrival
        $script:lateGuiRunning = $false
        $script:lateTunnelRunning = $false
        $raceSites = Read-ExceptSites
        $raceManaged = Get-Content -LiteralPath $ManagedPath -Raw
        $raceStops = $script:stops
        Assert-Deferred { Invoke-RoutingTransaction @('new.example') 'mock.exe' } "$lateArrival startup race was accepted"
        Assert-True ($script:stops -eq $raceStops) "$lateArrival startup race stopped a new session"
        Assert-True (Test-SitesEqual $raceSites (Read-ExceptSites)) "$lateArrival startup race changed registry routes"
        Assert-True ((Get-Content -LiteralPath $ManagedPath -Raw) -ceq $raceManaged) "$lateArrival startup race changed ownership"
        Assert-True ((Read-JsonFile $JournalPath).phase -ceq 'stopping') "$lateArrival startup race lost its untouched recovery journal"
        Remove-Item -LiteralPath $JournalPath -Force
    }
    ${function:Write-JsonAtomic} = $guardWriteJson

    # Startup during a Registry write is detected before ownership/status can be
    # committed. Rollback must not write behind the newly running client's back.
    $guardWriteRegistry = ${function:Write-RoutingRegistry}
    function Write-RoutingRegistry($Sites) {
        & $guardWriteRegistry $Sites
        $script:lateGuiRunning = $true
    }
    $script:lateGuiRunning = $false
    $script:lateTunnelRunning = $false
    $raceSites = Read-ExceptSites
    $raceManaged = Get-Content -LiteralPath $ManagedPath -Raw
    $raceStops = $script:stops
    $lateWriteFailure = $null
    try { $null = Invoke-RoutingTransaction @('new.example') 'mock.exe' }
    catch { $lateWriteFailure = $_ }
    Assert-True ($null -ne $lateWriteFailure -and $lateWriteFailure.Exception.Message.Contains('rollback')) 'Startup during write falsely reported success'
    Assert-True ($script:stops -eq $raceStops) 'Startup during write stopped the new GUI'
    Assert-True ((Get-Content -LiteralPath $ManagedPath -Raw) -ceq $raceManaged) 'Startup during write committed unapplied ownership'
    Assert-True ((Read-JsonFile $JournalPath).phase -ceq 'writing') 'Startup during write lost its recoverable snapshot'
    ${function:Write-RoutingRegistry} = $guardWriteRegistry
    $script:lateGuiRunning = $false
    Write-RoutingRegistry $raceSites
    Remove-Item -LiteralPath $JournalPath -Force
    ${function:Get-AmneziaSession} = $guardGetSession
    function Test-GuiRunning { return $false }
    function Test-TunnelRunning { return $false }
    Write-Host 'PASS: GUI/tunnel startup after preflight does not stop a new session or write routes'

    # Simulate a failed write, including a failed reconnect after rollback.
    $writeRegistry = ${function:Write-RoutingRegistry}
    $AllowVpnReconnect = $true
    function Write-RoutingRegistry($Sites) { throw 'Simulated write failure' }
    $script:restoreFails = $true
    Assert-Throws { Invoke-RoutingTransaction @('new.example') 'mock.exe' @{'new.example'=@('9.9.9.9')} } 'Write failure reported success'
    Assert-True ((Read-ExceptSites)['example.com'][0] -ceq '1.1.1.1') 'Failed write did not restore the previous list'
    Assert-True ((Read-JsonFile $JournalPath).phase -ceq 'restoring') 'Rollback lost reconnect journal'
    $script:restoreFails = $false
    Restore-PendingTransaction 'mock.exe'
    ${function:Write-RoutingRegistry} = $writeRegistry
    Write-Host 'PASS: write failure rolls back without losing recovery'

    function Get-AmneziaSession { return [pscustomobject]@{GuiRunning=$true;Connected=$true;AutoConnect=$false;ServerIndex=-1} }
    Assert-Throws { Invoke-RoutingTransaction @('new.example') 'mock.exe' } 'Unknown server index did not block restart'
    function Get-AmneziaSession { return [pscustomobject]@{GuiRunning=$true;Connected=$false;AutoConnect=$true;ServerIndex=-1} }
    Assert-Throws { Invoke-RoutingTransaction @('new.example') 'mock.exe' } 'Disconnected autoconnect session was restarted'
    Assert-True (-not (Test-Path -LiteralPath $JournalPath)) 'Preflight guard created a journal'

    ${function:Restore-AmneziaSession} = $restoreSession
    $AllowVpnReconnect = $false
    $script:started = $false
    $script:startArguments = @()
    function Test-GuiRunning { return $script:started }
    function Test-TunnelRunning { return $script:started }
    function Test-TunnelReady { return $script:started }
    # Прямой Start-Process из updater запустил бы AmneziaVPN с токеном задачи, то есть
    # с правами администратора: такое окно не открывается из трея (UIPI).
    function Start-Process { throw 'GUI must not inherit the updater token' }
    $startGui = ${function:Start-AmneziaGui}
    function Start-AmneziaGui([string]$ExePath, [string[]]$Arguments) {
        Assert-True ($ExePath -ceq 'mock.exe') 'Restore launched another executable'
        $script:started = $true
        $script:startArguments = @($Arguments)
    }
    Restore-AmneziaSession ([pscustomobject]@{GuiRunning=$false;Connected=$true;AutoConnect=$false;ServerIndex=2}) 'mock.exe'
    Assert-True ($script:started -and ($script:startArguments -join ' ') -ceq '--connect 2') 'Connected session with no GUI was not restored'
    Write-Host 'PASS: session preservation and server selection guards'

    Remove-Item function:Start-Process -ErrorAction SilentlyContinue
    ${function:Start-AmneziaGui} = $startGui
    # Test-Elevated is mocked above; ask the real token before registering a task.
    $realAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($realAdmin) {
        # Настоящая регистрация разовой задачи: проверяем, что RunLevel Limited проходит
        # в обеих оболочках и временная задача убирается за собой.
        $launchTask = "Amnezia-Route-Sync-Launch-$PID"
        function Test-GuiRunning { return $true }
        Start-AmneziaGui "$env:SystemRoot\System32\cmd.exe" @('/c', 'exit')
        Assert-True (-not (Get-ScheduledTask -TaskName $launchTask -ErrorAction SilentlyContinue)) `
            'Temporary launch task was left registered'
        Write-Host 'PASS: unelevated GUI launch task'
    } else {
        Write-Host 'SKIP: unelevated GUI launch task (нужны права администратора)'
    }
    Write-Host 'Windows regression tests: OK'
} finally {
    if (-not $testRegistry.StartsWith('Software\AmneziaRouteSync-Tests\')) { throw 'Unsafe registry cleanup target' }
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($testRegistry, $false)
    $resolvedRoot = [IO.Path]::GetFullPath($testRoot)
    $tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $resolvedRoot.StartsWith($tempParent, [StringComparison]::OrdinalIgnoreCase) -or
        (Split-Path -Leaf $resolvedRoot) -notlike 'amnezia-sync-test-*') { throw 'Unsafe temporary cleanup target' }
    Remove-Item -LiteralPath $resolvedRoot -Recurse -Force
}
