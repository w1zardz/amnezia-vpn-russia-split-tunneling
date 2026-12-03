# Automated tests for -ApplyDeferred and start-amnezia-fast.ps1 without touching real HKCU or VPN.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$updaterPath = Join-Path $PSScriptRoot 'update-amnezia-routes.ps1'
$fastPath = Join-Path $PSScriptRoot 'start-amnezia-fast.ps1'

# 1. Parameter conflict guard on -ApplyDeferred
$conflictFailed = $false
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $updaterPath -ApplyDeferred -DryRun 2>$null
    if ($LASTEXITCODE -ne 0) { $conflictFailed = $true }
} catch {
    $conflictFailed = $true
}
Assert-True $conflictFailed '-ApplyDeferred must reject incompatible switches like -DryRun'

# 2. Fast no-op when deferred-update.json does not exist
$emptyDir = Join-Path ([IO.Path]::GetTempPath()) ('amnezia-fast-empty-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $emptyDir -Force | Out-Null
try {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $updaterPath -ApplyDeferred -StateDir $emptyDir
    $sw.Stop()
    Assert-True ($LASTEXITCODE -eq 0) '-ApplyDeferred must exit 0 when no deferred-update.json is present'
    Assert-True ($sw.ElapsedMilliseconds -lt 3000) "-ApplyDeferred empty exit must be fast (took $($sw.ElapsedMilliseconds) ms)"
} finally {
    Remove-Item -LiteralPath $emptyDir -Recurse -Force -ErrorAction SilentlyContinue
}

# 3. Mocked end-to-end test of -ApplyDeferred:
#    a) When Amnezia is running -> keeps deferred-update.json untouched.
#    b) When Amnezia is stopped -> validates CIDRs/domains, applies transaction, writes status.json, deletes deferred-update.json.
#    c) Rejects malformed deferred entry.
$testDir = Join-Path ([IO.Path]::GetTempPath()) ('amnezia-fast-apply-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
try {
    $updaterSource = Get-Content -LiteralPath $updaterPath -Raw -Encoding UTF8
    $hooks = @'
function Get-AmneziaExePath { return 'mock-amnezia.exe' }
function Assert-AmneziaVersion { return '5.1.0.6' }
function Restore-PendingTransaction { }
function Get-AmneziaSession {
    $running = Test-Path -LiteralPath (Join-Path $StateDir 'mock-vpn-running')
    return [pscustomobject]@{ GuiRunning = $running; Connected = $running; AutoConnect = $true; ServerIndex = 0 }
}
function Invoke-RoutingTransaction([string[]]$Entries, [string]$ExePath, $DomainAddresses = @{}) {
    Set-Content -LiteralPath (Join-Path $StateDir 'applied-count.txt') -Value ([string]$Entries.Count) -Encoding UTF8
    return [pscustomobject]@{ Changed = $true; ManualCount = 2 }
}
'@
    $patchedUpdater = Join-Path $testDir 'patched-updater.ps1'
    $marker = '# --- основной сценарий ---------------------------------------------------------'
    Assert-True ($updaterSource.Contains($marker)) 'Main entrypoint marker must exist in updater'
    $patchedText = $updaterSource.Replace($marker, $hooks + "`r`n" + $marker)
    [IO.File]::WriteAllText($patchedUpdater, $patchedText, (New-Object Text.UTF8Encoding($true)))

    $validEntries = @()
    for ($i = 0; $i -lt 45; $i++) { $validEntries += "77.88.$i.0/24" }
    $validEntries += @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')

    $deferredFile = Join-Path $testDir 'deferred-update.json'
    [ordered]@{
        version = 1
        source = 'https://example.invalid/amnezia-ru-direct.json'
        reason = 'VPN active'
        entry_count = $validEntries.Count
        entries = $validEntries
        deferred_at = [DateTime]::UtcNow.ToString('o')
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $deferredFile -Encoding UTF8

    # Case 3a: VPN running -> deferred-update.json stays untouched
    New-Item -ItemType File -Path (Join-Path $testDir 'mock-vpn-running') -Force | Out-Null
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $patchedUpdater -ApplyDeferred -StateDir $testDir | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) '-ApplyDeferred while VPN running must exit 0'
    Assert-True (Test-Path -LiteralPath $deferredFile) 'deferred-update.json must be preserved while VPN is running'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $testDir 'applied-count.txt'))) 'Must not apply while VPN is running'

    # Case 3b: VPN stopped -> applies entries, writes status.json, deletes deferred-update.json
    Remove-Item -LiteralPath (Join-Path $testDir 'mock-vpn-running') -Force
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $patchedUpdater -ApplyDeferred -StateDir $testDir | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) '-ApplyDeferred while VPN stopped must exit 0'
    Assert-True (-not (Test-Path -LiteralPath $deferredFile)) 'deferred-update.json must be removed after successful apply'
    Assert-True ((Get-Content -LiteralPath (Join-Path $testDir 'applied-count.txt') -Raw).Trim() -eq '48') 'All 48 validated entries must be passed to Invoke-RoutingTransaction'
    $writtenStatus = Get-Content -LiteralPath (Join-Path $testDir 'status.json') -Raw | ConvertFrom-Json
    Assert-True ($writtenStatus.entry_count -eq 48 -and $writtenStatus.effective_route_count -eq 45 -and $writtenStatus.manual_entries_preserved -eq 2) 'status.json must reflect applied deferred entries'

    # Case 3c: Malformed entry -> fails closed without calling Invoke-RoutingTransaction
    Remove-Item -LiteralPath (Join-Path $testDir 'applied-count.txt') -Force
    $badEntries = @($validEntries) + @('not a valid cidr or host!!!')
    [ordered]@{ version = 1; source = 'bad'; entry_count = $badEntries.Count; entries = $badEntries } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $deferredFile -Encoding UTF8
    $badRejected = $false
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $patchedUpdater -ApplyDeferred -StateDir $testDir 2>$null
        if ($LASTEXITCODE -ne 0) { $badRejected = $true }
    } catch { $badRejected = $true }
    Assert-True $badRejected 'Malformed entry in deferred-update.json must be rejected'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $testDir 'applied-count.txt'))) 'Malformed deferred list must never reach Invoke-RoutingTransaction'
} finally {
    Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue
}

# 4. Syntax & dry-run check of start-amnezia-fast.ps1 with fake exe
$fakeDir = Join-Path ([IO.Path]::GetTempPath()) ('amnezia-fast-launcher-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fakeDir -Force | Out-Null
try {
    $fakeExe = Join-Path $fakeDir 'AmneziaVPN.exe'
    Set-Content -LiteralPath $fakeExe -Value '' -Encoding ASCII
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fastPath -AmneziaExe $fakeExe -StateDir $fakeDir -MaxWaitSeconds 1 -DryRun
    Assert-True ($LASTEXITCODE -eq 0) 'start-amnezia-fast.ps1 -DryRun must succeed'
} finally {
    Remove-Item -LiteralPath $fakeDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output 'PASS: -ApplyDeferred (running skip, stopped apply, malformed rejection) and start-amnezia-fast.ps1 verified.'
