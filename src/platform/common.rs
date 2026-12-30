use std::collections::BTreeMap;
use std::io::{Read, Write};

use sha2::{Digest, Sha256};

use crate::error::{AppError, Result};
use crate::qt::{
    decode_linux_ini_variant, encode_linux_ini_variant, patch_qt_ini_section, read_qt_ini_value,
};
use crate::sync::{ROUTE_MODE_VPN_ALL_EXCEPT_SITES, RoutingState};

// --- macOS SMB multichannel (~/Library/Preferences/nsmb.conf) ----------------

pub const SMB_MARK: &str = "# amnezia-route-sync: SMB multichannel off";

pub enum SmbPatchOutcome {
    AlreadyConfiguredByUser,
    AlreadyPatchedByUs,
    Patched(String),
}

pub fn patch_nsmb_conf(existing: Option<&str>) -> SmbPatchOutcome {
    if let Some(text) = existing {
        let has_mc_on = text.lines().any(|line| {
            let t = line.trim_start();
            if t.starts_with('#') || t.starts_with(';') {
                return false;
            }
            if let Some((k, _)) = t.split_once('=') {
                k.trim().eq_ignore_ascii_case("mc_on")
            } else {
                false
            }
        });
        if has_mc_on {
            if text.contains(SMB_MARK) {
                return SmbPatchOutcome::AlreadyPatchedByUs;
            }
            return SmbPatchOutcome::AlreadyConfiguredByUser;
        }

        let mut out_lines = Vec::new();
        let mut inserted = false;
        for line in text.lines() {
            out_lines.push(line.to_string());
            if !inserted && line.trim().eq_ignore_ascii_case("[default]") {
                out_lines.push(SMB_MARK.to_string());
                out_lines.push("mc_on=no".to_string());
                inserted = true;
            }
        }
        if inserted {
            let mut joined = out_lines.join("\n");
            joined.push('\n');
            return SmbPatchOutcome::Patched(joined);
        }

        let mut prepended = format!("{SMB_MARK} (section)\n[default]\n{SMB_MARK}\nmc_on=no\n");
        prepended.push_str(text);
        if !prepended.ends_with('\n') {
            prepended.push('\n');
        }
        SmbPatchOutcome::Patched(prepended)
    } else {
        SmbPatchOutcome::Patched(format!(
            "{SMB_MARK} (section)\n[default]\n{SMB_MARK}\nmc_on=no\n"
        ))
    }
}

/// Возвращает `None`, если после снятия наших строк файл оказался пустым (или только с пустым `[default]`),
/// и его нужно удалить; иначе `Some(новый_текст)`.
pub fn unpatch_nsmb_conf(existing: &str) -> Option<String> {
    if !existing.contains(SMB_MARK) {
        return Some(existing.to_string());
    }
    let section_mark = format!("{SMB_MARK} (section)");
    let mut out_lines = Vec::new();
    let mut header = false;
    let mut skip = false;

    for line in existing.lines() {
        if line == section_mark {
            header = true;
            continue;
        }
        if header && line.trim().eq_ignore_ascii_case("[default]") {
            header = false;
            continue;
        }
        if line == SMB_MARK {
            header = false;
            skip = true;
            continue;
        }
        if skip && line.trim() == "mc_on=no" {
            skip = false;
            continue;
        }
        header = false;
        skip = false;
        out_lines.push(line);
    }

    let has_meaningful = out_lines.iter().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.eq_ignore_ascii_case("[default]")
    });
    if !has_meaningful {
        None
    } else {
        let mut joined = out_lines.join("\n");
        joined.push('\n');
        Some(joined)
    }
}

// --- macOS LaunchAgent plist generator ---------------------------------------

pub fn build_macos_launch_agent_plist(
    binary_path: &str,
    sync_args: &[String],
    pending_path: &str,
    stdout_log: &str,
    stderr_log: &str,
) -> Result<Vec<u8>> {
    use plist::{Dictionary, Value};

    let mut prog_args = Vec::with_capacity(2 + sync_args.len());
    prog_args.push(Value::String(binary_path.to_string()));
    prog_args.push(Value::String("sync".to_string()));
    for arg in sync_args {
        prog_args.push(Value::String(arg.clone()));
    }

    let mut path_state = Dictionary::new();
    path_state.insert(pending_path.to_string(), Value::Boolean(true));

    let mut keep_alive = Dictionary::new();
    keep_alive.insert("PathState".to_string(), Value::Dictionary(path_state));

    let mut calendar = Dictionary::new();
    calendar.insert("Weekday".to_string(), Value::Integer(0.into()));
    calendar.insert("Hour".to_string(), Value::Integer(12.into()));
    calendar.insert("Minute".to_string(), Value::Integer(0.into()));

    let mut root = Dictionary::new();
    root.insert(
        "Label".to_string(),
        Value::String("io.github.amnezia-route-sync".to_string()),
    );
    root.insert("ProgramArguments".to_string(), Value::Array(prog_args));
    root.insert("RunAtLoad".to_string(), Value::Boolean(false));
    root.insert("KeepAlive".to_string(), Value::Dictionary(keep_alive));
    root.insert(
        "StartCalendarInterval".to_string(),
        Value::Dictionary(calendar),
    );
    root.insert(
        "ProcessType".to_string(),
        Value::String("Background".to_string()),
    );
    root.insert("LowPriorityIO".to_string(), Value::Boolean(true));
    root.insert("ThrottleInterval".to_string(), Value::Integer(60.into()));
    root.insert(
        "StandardOutPath".to_string(),
        Value::String(stdout_log.to_string()),
    );
    root.insert(
        "StandardErrorPath".to_string(),
        Value::String(stderr_log.to_string()),
    );

    let mut buf = Vec::new();
    plist::to_writer_xml(&mut buf, &Value::Dictionary(root))
        .map_err(|e| AppError::Update(format!("ошибка генерации LaunchAgent plist: {e}")))?;
    buf.push(b'\n');
    Ok(buf)
}

// --- Linux systemd user units & AmneziaVPN.conf INI --------------------------

fn systemd_escape_inner(arg: &str) -> String {
    let mut escaped = String::with_capacity(arg.len() + 8);
    for ch in arg.chars() {
        match ch {
            '%' => escaped.push_str("%%"),
            '$' => escaped.push_str("$$"),
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn systemd_quote_arg(arg: &str) -> String {
    let escaped = systemd_escape_inner(arg);
    if arg.is_empty()
        || arg.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | ';'))
    {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

pub fn render_linux_systemd_service(binary_path: &str, extra_args: &[String]) -> String {
    let mut exec = format!("\"{}\" sync", systemd_escape_inner(binary_path));
    for arg in extra_args {
        exec.push(' ');
        exec.push_str(&systemd_quote_arg(arg));
    }
    format!(
        "[Unit]\n\
         Description=Amnezia RU Direct Split-Tunneling Route Sync\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={exec}\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         TimeoutStartSec=180\n"
    )
}

pub fn render_linux_systemd_timer() -> &'static str {
    "[Unit]\n\
     Description=Weekly Amnezia RU Direct Split-Tunneling Update (Sunday 12:00)\n\
     \n\
     [Timer]\n\
     OnCalendar=Sun *-*-* 12:00:00\n\
     Persistent=true\n\
     RandomizedDelaySec=120\n\
     \n\
     [Install]\n\
     WantedBy=timers.target\n"
}

pub fn parse_linux_conf_routing_state(ini_text: &str) -> Result<RoutingState> {
    let sites = match read_qt_ini_value(ini_text, "Conf", "ExceptSites") {
        None => BTreeMap::new(),
        Some(val) if val.is_empty() => BTreeMap::new(),
        Some(val) => decode_linux_ini_variant(&val)?,
    };
    let mode = read_qt_ini_value(ini_text, "Conf", "routeMode")
        .and_then(|v| v.trim_matches('"').parse::<i32>().ok());
    let enabled = read_qt_ini_value(ini_text, "Conf", "sitesSplitTunnelingEnabled").and_then(|v| {
        let low = v.trim_matches('"').to_ascii_lowercase();
        match low.as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        }
    });
    Ok(RoutingState {
        sites,
        mode,
        enabled,
    })
}

pub fn apply_linux_conf_routing_state(ini_text: &str, desired: &RoutingState) -> Result<String> {
    let encoded_sites = encode_linux_ini_variant(&desired.sites)?;
    let mode_str = desired
        .mode
        .unwrap_or(ROUTE_MODE_VPN_ALL_EXCEPT_SITES)
        .to_string();
    let enabled_opt = desired.enabled.map(|b| if b { "true" } else { "false" });

    let patched = patch_qt_ini_section(
        ini_text,
        "Conf",
        &[
            ("ExceptSites", Some(encoded_sites.as_str())),
            ("routeMode", Some(mode_str.as_str())),
            ("sitesSplitTunnelingEnabled", enabled_opt),
        ],
    );
    Ok(patched)
}

pub fn hash_linux_conf_servers_section(ini_text: &str) -> String {
    let ini_text = crate::util::strip_utf8_bom(ini_text);
    let mut hasher = Sha256::new();
    let mut in_servers = false;
    for raw_line in ini_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = &trimmed[1..trimmed.len() - 1].trim();
            in_servers = *sec == "Servers" || sec.starts_with("Servers/");
        }
        if in_servers {
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\n");
        }
    }
    format!("{:x}", hasher.finalize())
}

// --- RTMP simple handshake (C0+C1 / S0+S1 / C2 / S2, no stream key!) ---------

pub fn perform_rtmp_handshake<S: Read + Write>(stream: &mut S) -> Result<()> {
    let mut c0c1 = vec![0u8; 1537];
    let _ = getrandom::getrandom(&mut c0c1[9..]);
    c0c1[0] = 3; // RTMP version 3
    // bytes 1..9 remain zero (time=0, version=0 -> simple handshake)

    stream
        .write_all(&c0c1)
        .and_then(|_| stream.flush())
        .map_err(|e| AppError::Update(format!("RTMP write C0C1 failed: {e}")))?;

    let mut s0s1 = vec![0u8; 1537];
    stream
        .read_exact(&mut s0s1)
        .map_err(|e| AppError::Update(format!("Incomplete RTMP handshake (S0S1): {e}")))?;
    if s0s1[0] != 3 {
        return Err(AppError::Update(format!(
            "Unexpected RTMP version: {}",
            s0s1[0]
        )));
    }

    // C2 echoes S1
    stream
        .write_all(&s0s1[1..1537])
        .and_then(|_| stream.flush())
        .map_err(|e| AppError::Update(format!("RTMP write C2 failed: {e}")))?;

    let mut s2 = vec![0u8; 1536];
    stream
        .read_exact(&mut s2)
        .map_err(|e| AppError::Update(format!("Incomplete RTMP handshake (S2): {e}")))?;

    // S2 bytes 8..1536 must echo C1 random bytes (c0c1[9..1537])
    if s2[8..1536] != c0c1[9..1537] {
        return Err(AppError::Update("Invalid RTMP echo in S2".to_string()));
    }
    Ok(())
}

// --- Interface change debounce state machine (WFP watch) ---------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchWake {
    Change,
    Fallback,
}

pub fn wait_for_interface_changes<W, C>(
    mut wait_fn: W,
    mut clock_ms: C,
    fallback_ms: u32,
    quiet_ms: u32,
    maximum_ms: u32,
) -> WatchWake
where
    W: FnMut(u32) -> bool,
    C: FnMut() -> u64,
{
    if !wait_fn(fallback_ms) {
        return WatchWake::Fallback;
    }
    let deadline = clock_ms() + (maximum_ms as u64);
    loop {
        let now = clock_ms();
        if now >= deadline {
            return WatchWake::Change;
        }
        let remaining = (deadline - now) as u32;
        if !wait_fn(quiet_ms.min(remaining)) {
            return WatchWake::Change;
        }
    }
}

pub fn run_interface_watch<R, W>(continuous: bool, mut refresh: R, mut wait_step: W) -> Result<()>
where
    R: FnMut() -> Result<()>,
    W: FnMut() -> Result<()>,
{
    loop {
        refresh()?;
        if !continuous {
            return Ok(());
        }
        wait_step()?;
    }
}

// --- Fast-startup metric comparison ------------------------------------------

pub fn wired_beats_competitors(
    wired_total_metrics: &[u32],
    competitor_total_metrics: &[u32],
) -> bool {
    let Some(&wired_best) = wired_total_metrics.iter().min() else {
        return false;
    };
    competitor_total_metrics
        .iter()
        .all(|&comp| wired_best < comp)
}

/// Проверяет аргумент запуска Node.js на принадлежность к `@anthropic-ai/claude-code`
/// (включая глобальные симлинки npm/Homebrew вроде `/opt/homebrew/bin/claude` и относительные пути).
pub fn is_claude_cli_entrypoint(arg: &str, base_dir: Option<&std::path::Path>) -> bool {
    if arg.is_empty() || arg.starts_with('-') {
        return false;
    }
    let p = std::path::Path::new(arg);
    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if fname != "cli.js" && fname != "claude" {
        return false;
    }
    if arg.contains("@anthropic-ai/claude-code") {
        return true;
    }
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(dir) = base_dir {
        dir.join(p)
    } else {
        return false;
    };
    let Ok(resolved) = candidate.canonicalize() else {
        return false;
    };
    if resolved
        .to_string_lossy()
        .replace('\\', "/")
        .contains("@anthropic-ai/claude-code")
    {
        return true;
    }
    if let Some(parent) = resolved.parent() {
        if let Ok(pkg_raw) = std::fs::read_to_string(parent.join("package.json")) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&pkg_raw) {
                if val.get("name").and_then(|v| v.as_str()) == Some("@anthropic-ai/claude-code") {
                    return true;
                }
            }
        }
    }
    false
}
