<#
.SYNOPSIS
Комплексная оптимизация быстрого холодного старта Windows + AmneziaVPN + RU Direct без задержки 25 секунд.

.DESCRIPTION
1. Отключает HiberbootEnabled (фикс ошибки привязки Wintun Tcpip 4207 после выключения ПК).
2. Расширяет динамический пул UDP-портов до 49 152 (16384..65535, фикс Tcpip 4266).
3. Переводит ядерный драйвер AmneziaVPNSplitTunnel в ручной запуск (demand) и фиксирует
   appsSplitTunnelingEnabled = false при активном sitesSplitTunnelingEnabled = true (обход Issue #1996).
4. Отключает конкурирующий автозапуск сторонних прокси/VPN (BrowsecAutoLaunch, HappService -> Manual),
   НЕ затрагивая Apple Mobile Device Service и Bonjour Service (нужны для веб-камеры iPhone / OBS).
5. Устанавливает актуальный updater из репозитория, настраивает ежедневное фоновое обновление
   списков в 07:30 и регистрирует задачу \AmneziaVPN-FastAutostart (0 с задержки, Priority 4,
   RunLevel Limited, автоприменение deferred-update.json до запуска туннеля).
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$ApplyRoutesNow,
    [switch]$KeepCodexOpen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($ApplyRoutesNow) { $argList += '-ApplyRoutesNow' }
    if ($KeepCodexOpen) { $argList += '-KeepCodexOpen' }
    $proc = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argList -Verb RunAs -PassThru -Wait
    exit $proc.ExitCode
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$InstallScript = Join-Path $ScriptDir 'install.ps1'
$FastLauncherSrc = Join-Path $ScriptDir 'start-amnezia-fast.ps1'
$LocalList = Join-Path $RepoRoot 'dist\amnezia-ru-direct.json'
$InstallDir = Join-Path $env:LOCALAPPDATA 'AmneziaRouteSync'
$InstalledUpdater = Join-Path $InstallDir 'update-amnezia-routes.ps1'
$InstalledFastLauncher = Join-Path $InstallDir 'start-amnezia-fast.ps1'
$ConfPath = 'HKCU:\Software\AmneziaVPN.ORG\AmneziaVPN\Conf'
$PowerShellExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

Write-Host '[1/5] Отключение HiberbootEnabled и расширение пула эфемерных UDP-портов...'
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -Value 0 -Type DWord
& netsh int ipv4 set dynamicport udp start=16384 num=49152 | Out-Null
& netsh int ipv6 set dynamicport udp start=16384 num=49152 | Out-Null

Write-Host '[2/5] Перевод драйвера AmneziaVPNSplitTunnel в demand и отключение фоновых конфликтов (Apple/Bonjour сохранены)...'
& sc.exe config AmneziaVPNSplitTunnel start= demand | Out-Null

foreach ($svcName in @('HappService', 'LDPlayerENSvr')) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        Set-Service -Name $svcName -StartupType Manual -ErrorAction SilentlyContinue
        if ($svcName -eq 'HappService' -and $svc.Status -eq 'Running') {
            Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
        }
    }
}

$browsecTask = Get-ScheduledTask -TaskPath '\' -TaskName 'BrowsecAutoLaunch' -ErrorAction SilentlyContinue
if ($browsecTask -and $browsecTask.State -ne 'Disabled') {
    Disable-ScheduledTask -TaskPath '\' -TaskName 'BrowsecAutoLaunch' | Out-Null
}
Get-Process -Name 'Browsec' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

if (Test-Path -LiteralPath $ConfPath) {
    Set-ItemProperty -Path $ConfPath -Name 'appsSplitTunnelingEnabled' -Value 'false' -Type String
    Set-ItemProperty -Path $ConfPath -Name 'sitesSplitTunnelingEnabled' -Value 'true' -Type String
    Set-ItemProperty -Path $ConfPath -Name 'routeMode' -Value 2 -Type DWord
    Set-ItemProperty -Path $ConfPath -Name 'saveLogs' -Value 'false' -Type String
}

Write-Host '[3/5] Обновление AmneziaRouteSync и подготовка актуального списка RU Direct...'
& $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $InstallScript
if ($LASTEXITCODE -ne 0) { throw "install.ps1 завершился с кодом $LASTEXITCODE" }

Copy-Item -LiteralPath $FastLauncherSrc -Destination $InstalledFastLauncher -Force

# Ежедневная проверка обновлений списков в 07:30 утра (StartWhenAvailable подтянет пропуск в фоне без разрыва активного VPN).
$syncTaskName = "Amnezia-Split-Route-Sync-$($identity.User.Value)"
$dailyTrigger = New-ScheduledTaskTrigger -Daily -At '07:30'
Set-ScheduledTask -TaskName $syncTaskName -Trigger @($dailyTrigger) | Out-Null

Write-Host '[4/5] Настройка мгновенного автозапуска \AmneziaVPN-FastAutostart (0 сек задержки, Priority 4)...'
$runKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
if (Get-ItemProperty -Path $runKey -Name 'AmneziaVPN' -ErrorAction SilentlyContinue) {
    Remove-ItemProperty -Path $runKey -Name 'AmneziaVPN' -Force
}
if (Get-ScheduledTask -TaskPath '\' -TaskName 'AmneziaVPN-DelayedAutostart' -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskPath '\' -TaskName 'AmneziaVPN-DelayedAutostart' -Confirm:$false -ErrorAction SilentlyContinue
}

$fastArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$InstalledFastLauncher`""
$fastAction = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $fastArgs -WorkingDirectory $InstallDir
$fastTrigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$fastPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
$fastSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
$fastSettings.Priority = 4
Register-ScheduledTask -TaskName 'AmneziaVPN-FastAutostart' -TaskPath '\' -Action $fastAction -Trigger $fastTrigger -Principal $fastPrincipal -Settings $fastSettings `
    -Description 'Быстрый координированный автозапуск AmneziaVPN при входе (без задержки 25с, с проверкой приоритета Ethernet и автоприменением deferred-update.json).' -Force | Out-Null

if ($ApplyRoutesNow) {
    Write-Host '[5/5] Применение актуального списка RU Direct с быстрым переподключением туннеля...'
    $applyArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $InstalledUpdater, '-AllowVpnReconnect')
    if ($KeepCodexOpen) { $applyArgs += '-KeepCodexOpen' }
    if (Test-Path -LiteralPath $LocalList -PathType Leaf) { $applyArgs += @('-Source', $LocalList) }
    & $PowerShellExe @applyArgs
    if ($LASTEXITCODE -ne 0) { throw "update-amnezia-routes.ps1 завершился с кодом $LASTEXITCODE" }
} else {
    Write-Host '[5/5] Список подготовлен (если VPN активен — записан в deferred-update.json и применится за ~150 мс перед следующим стартом VPN).'
}

Write-Host 'Готово: быстрый старт сети и AmneziaVPN настроен.'
