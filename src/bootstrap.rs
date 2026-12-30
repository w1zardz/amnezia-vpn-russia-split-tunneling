use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::error::{AppError, Result};
use crate::util::{atomic_write, atomic_write_executable};

pub const DEFAULT_REPO: &str = "w1zardz/amnezia-vpn-russia-split-tunneling";

pub const BIN_WINDOWS_X64: &str = "amnezia-route-sync-windows-x86_64.exe";
pub const BIN_MACOS_UNIVERSAL: &str = "amnezia-route-sync-macos-universal";
pub const BIN_LINUX_X64: &str = "amnezia-route-sync-linux-x86_64";
pub const BIN_LINUX_ARM64: &str = "amnezia-route-sync-linux-aarch64";

pub fn parse_sha256sums(text: &str) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hash), Some(raw_name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let hash_lower = hash.to_ascii_lowercase();
        if hash_lower.len() != 64 || !hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::Build(format!(
                "некорректный SHA-256 в SHA256SUMS: {hash}"
            )));
        }
        let name = raw_name.trim_start_matches('*');
        let base_name = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(name);
        map.insert(base_name.to_string(), hash_lower);
    }
    Ok(map)
}

fn release_download_base(repo: &str, tag: Option<&str>) -> String {
    match tag.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => format!("https://github.com/{repo}/releases/download/{t}"),
        None => format!("https://github.com/{repo}/releases/latest/download"),
    }
}

pub fn render_windows_bat(repo: &str, sha256_win: &str, action: &str, tag: Option<&str>) -> String {
    let dl_base = release_download_base(repo, tag);
    let (title, subcmd, done_msg) = if action == "uninstall" {
        (
            "Российские сайты без VPN — отключение автообновления AmneziaVPN",
            "uninstall",
            "Автообновление удалено. Список в AmneziaVPN сохранён.",
        )
    } else {
        (
            "Российские сайты без VPN — установка для AmneziaVPN",
            "install",
            "Автообновление установлено (нативный Rust-клиент). Актуальное расписание указано выше.",
        )
    };
    let lines = [
        "@echo off",
        "chcp 65001 >nul",
        "setlocal",
        "set \"RESULT=0\"",
        "set \"WORK=\"",
        "set \"WORK_OWNED=0\"",
        &format!("title {title}"),
        "",
        "powershell -NoProfile -NonInteractive -Command \"if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 } else { exit 1 }\" >nul 2>&1",
        "if errorlevel 1 (",
        "    if \"%~1\"==\"--elevated\" (",
        "        echo ОШИБКА: не удалось получить права администратора.",
        "        set \"RESULT=1\"",
        "        goto end",
        "    )",
        "    echo Запрашиваю права администратора — нажмите «Да» в окне Windows.",
        "    set \"SELF_BAT=%~f0\"",
        "    powershell -NoProfile -Command \"Start-Process -FilePath $env:SELF_BAT -ArgumentList '--elevated' -Verb RunAs\"",
        "    exit /b",
        ")",
        "",
        &format!("set \"EXPECTED_SHA={sha256_win}\""),
        &format!("set \"BIN_URL={dl_base}/{BIN_WINDOWS_X64}\""),
        "set \"LOCAL_BIN=%LOCALAPPDATA%\\AmneziaRouteSync\\amnezia-route-sync.exe\"",
        "",
        if action == "uninstall" {
            "if exist \"%LOCAL_BIN%\" (set \"TARGET_BIN=%LOCAL_BIN%\" & goto run)"
        } else {
            "rem Скачиваем актуальный проверенный бинарник из GitHub Releases"
        },
        ":pick_work",
        "set \"WORK=%TEMP%\\amnezia-route-sync-%RANDOM%-%RANDOM%\"",
        "if exist \"%WORK%\" goto pick_work",
        "mkdir \"%WORK%\"",
        "if errorlevel 1 (set \"WORK=\" & goto failed)",
        "set \"WORK_OWNED=1\"",
        "set \"TARGET_BIN=%WORK%\\amnezia-route-sync.exe\"",
        "echo Скачиваю нативный клиент amnezia-route-sync с GitHub...",
        "curl.exe -fsSL --proto \"=https\" --tlsv1.2 \"%BIN_URL%\" -o \"%TARGET_BIN%\"",
        "if errorlevel 1 goto failed",
        "powershell -NoProfile -Command \"$h = (Get-FileHash -LiteralPath $env:TARGET_BIN -Algorithm SHA256).Hash.ToLowerInvariant(); if ($h -ne $env:EXPECTED_SHA) { Write-Error ('SHA-256 mismatch: ' + $h); exit 1 }\"",
        "if errorlevel 1 goto failed",
        "",
        ":run",
        &format!("\"%TARGET_BIN%\" {subcmd}"),
        "if errorlevel 1 goto failed",
        "echo.",
        &format!("echo {done_msg}"),
        "goto end",
        "",
        ":failed",
        "set \"RESULT=1\"",
        "echo.",
        "echo Операция завершилась ошибкой — причина указана выше.",
        "",
        ":end",
        "if \"%WORK_OWNED%\"==\"1\" if defined WORK if exist \"%WORK%\" rmdir /s /q \"%WORK%\" >nul 2>&1",
        "echo.",
        "pause",
        "exit /b %RESULT%",
        "",
    ];
    lines.join("\r\n")
}

pub fn render_macos_command(
    repo: &str,
    sha256_mac: &str,
    action: &str,
    tag: Option<&str>,
) -> String {
    let dl_base = release_download_base(repo, tag);
    let subcmd = if action == "uninstall" {
        "uninstall"
    } else {
        "install"
    };
    format!(
        r#"#!/bin/bash
# Нативный установщик RU Direct (Rust) для macOS — без Python, Swift и Xcode CLT.
set -Eeuo pipefail

EXPECTED_SHA="{sha256_mac}"
BIN_URL="{dl_base}/{BIN_MACOS_UNIVERSAL}"
LOCAL_BIN="${{HOME}}/Library/Application Support/AmneziaRouteSync/amnezia-route-sync"
WORK=""

cleanup() {{
    [[ -n "${{WORK}}" && -d "${{WORK}}" ]] && rm -rf -- "${{WORK}}"
    return 0
}}
trap cleanup EXIT

pause_on_exit() {{
    local rc="$1"
    if [[ -t 0 ]]; then
        echo
        read -r -p "Нажмите Enter, чтобы закрыть окно. " _ || true
    fi
    exit "${{rc}}"
}}
trap 'pause_on_exit $?' ERR
trap 'pause_on_exit 130' INT

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Этот скрипт предназначен только для macOS" >&2
    false
fi

if [[ "{subcmd}" == "uninstall" && -x "${{LOCAL_BIN}}" ]]; then
    "${{LOCAL_BIN}}" uninstall
    pause_on_exit 0
fi

TMP_BASE="${{TMPDIR:-/tmp}}"
TMP_BASE="${{TMP_BASE%/}}"
WORK="$(mktemp -d "${{TMP_BASE:-/tmp}}/amnezia-route-sync.XXXXXX")"
TARGET_BIN="${{WORK}}/amnezia-route-sync"

echo "Скачиваю нативный клиент amnezia-route-sync (universal macOS)..."
/usr/bin/curl -fsSL --proto '=https' --tlsv1.2 "${{BIN_URL}}" -o "${{TARGET_BIN}}"
ACTUAL_SHA="$(/usr/bin/shasum -a 256 "${{TARGET_BIN}}" | awk '{{print tolower($1)}}')"
if [[ "${{ACTUAL_SHA}}" != "${{EXPECTED_SHA}}" ]]; then
    echo "ОШИБКА: контрольная сумма SHA-256 не совпала (${{ACTUAL_SHA}})" >&2
    false
fi
chmod 700 "${{TARGET_BIN}}"
/usr/bin/xattr -d com.apple.quarantine "${{TARGET_BIN}}" >/dev/null 2>&1 || true

"${{TARGET_BIN}}" {subcmd}
pause_on_exit 0
"#
    )
}

pub fn render_linux_sh(
    repo: &str,
    sha256_x64: &str,
    sha256_arm64: &str,
    action: &str,
    tag: Option<&str>,
) -> String {
    let dl_base = release_download_base(repo, tag);
    let subcmd = if action == "uninstall" {
        "uninstall"
    } else {
        "install"
    };
    format!(
        r#"#!/usr/bin/env sh
# Нативный установщик RU Direct (Rust) для Linux (x86_64 / aarch64).
set -eu

SHA_X64="{sha256_x64}"
SHA_ARM64="{sha256_arm64}"
LOCAL_BIN="${{HOME}}/.local/bin/amnezia-route-sync"

if [ "$(uname -s)" != "Linux" ]; then
    echo "Этот скрипт предназначен только для Linux" >&2
    exit 1
fi

if [ "{subcmd}" = "uninstall" ] && [ -x "${{LOCAL_BIN}}" ]; then
    exec "${{LOCAL_BIN}}" uninstall
fi

ARCH="$(uname -m)"
case "${{ARCH}}" in
    x86_64|amd64)
        ASSET="{BIN_LINUX_X64}"
        EXPECTED_SHA="${{SHA_X64}}"
        ;;
    aarch64|arm64)
        ASSET="{BIN_LINUX_ARM64}"
        EXPECTED_SHA="${{SHA_ARM64}}"
        ;;
    *)
        echo "Неподдерживаемая архитектура Linux: ${{ARCH}}" >&2
        exit 1
        ;;
esac

TMP_BASE="${{TMPDIR:-/tmp}}"
TMP_BASE="${{TMP_BASE%/}}"
WORK="$(mktemp -d "${{TMP_BASE:-/tmp}}/amnezia-route-sync.XXXXXX")"
trap 'rm -rf -- "${{WORK}}"' EXIT INT TERM
TARGET_BIN="${{WORK}}/amnezia-route-sync"
BIN_URL="{dl_base}/${{ASSET}}"

echo "Скачиваю нативный клиент ${{ASSET}}..."
if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "${{BIN_URL}}" -o "${{TARGET_BIN}}"
elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --secure-protocol=TLSv1_2 -O "${{TARGET_BIN}}" "${{BIN_URL}}"
else
    echo "ОШИБКА: для загрузки требуется curl или wget" >&2
    exit 1
fi
ACTUAL_SHA="$(sha256sum "${{TARGET_BIN}}" | cut -d' ' -f1 | tr '[:upper:]' '[:lower:]')"
if [ "${{ACTUAL_SHA}}" != "${{EXPECTED_SHA}}" ]; then
    echo "ОШИБКА: контрольная сумма SHA-256 не совпала (${{ACTUAL_SHA}})" >&2
    exit 1
fi
chmod 700 "${{TARGET_BIN}}"
"${{TARGET_BIN}}" {subcmd}
"#
    )
}

pub fn run_render_bootstrap(
    output_dir: &Path,
    sha256_file: &Path,
    repo: &str,
    tag: Option<&str>,
) -> Result<()> {
    let raw = fs::read_to_string(sha256_file)?;
    let sums = parse_sha256sums(&raw)?;

    let get_sha = |name: &str| -> Result<&str> {
        sums.get(name).map(String::as_str).ok_or_else(|| {
            AppError::Build(format!(
                "в {} отсутствует хэш для {name}",
                sha256_file.display()
            ))
        })
    };

    let sha_win = get_sha(BIN_WINDOWS_X64)?;
    let sha_mac = get_sha(BIN_MACOS_UNIVERSAL)?;
    let sha_lin_x64 = get_sha(BIN_LINUX_X64)?;
    let sha_lin_arm64 = get_sha(BIN_LINUX_ARM64)?;

    fs::create_dir_all(output_dir)?;

    atomic_write(
        &output_dir.join("install-windows.bat"),
        render_windows_bat(repo, sha_win, "install", tag).as_bytes(),
    )?;
    atomic_write(
        &output_dir.join("uninstall-windows.bat"),
        render_windows_bat(repo, sha_win, "uninstall", tag).as_bytes(),
    )?;
    atomic_write_executable(
        &output_dir.join("install-macos.command"),
        render_macos_command(repo, sha_mac, "install", tag).as_bytes(),
    )?;
    atomic_write_executable(
        &output_dir.join("uninstall-macos.sh"),
        render_macos_command(repo, sha_mac, "uninstall", tag).as_bytes(),
    )?;
    atomic_write_executable(
        &output_dir.join("install-linux.sh"),
        render_linux_sh(repo, sha_lin_x64, sha_lin_arm64, "install", tag).as_bytes(),
    )?;
    atomic_write_executable(
        &output_dir.join("uninstall-linux.sh"),
        render_linux_sh(repo, sha_lin_x64, sha_lin_arm64, "uninstall", tag).as_bytes(),
    )?;

    println!(
        "Сгенерированы bootstrap-установщики в {} с проверенными SHA-256",
        output_dir.display()
    );
    Ok(())
}
