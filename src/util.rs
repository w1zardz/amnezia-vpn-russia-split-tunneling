use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use serde::Serialize;
use tempfile::NamedTempFile;

use crate::error::{AppError, Result};

pub const USER_AGENT: &str = "amnezia-route-sync/3.0";

pub fn json_bytes<T: Serialize>(payload: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(payload)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn atomic_write(path: &Path, payload: &[u8]) -> Result<()> {
    atomic_write_with_mode(path, payload, None)
}

pub fn atomic_write_private(path: &Path, payload: &[u8]) -> Result<()> {
    atomic_write_with_mode(path, payload, Some(0o600))
}

pub fn atomic_write_executable(path: &Path, payload: &[u8]) -> Result<()> {
    atomic_write_with_mode(path, payload, Some(0o755))
}

fn atomic_write_with_mode(path: &Path, payload: &[u8], unix_mode: Option<u32>) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    if !parent_existed && unix_mode == Some(0o600) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(payload)?;

    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = unix_mode;

    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|err| AppError::Io(err.error))?;
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[allow(deprecated)]
pub fn ensure_rustls_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[allow(deprecated)]
pub fn build_tls_client_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CFG: OnceLock<std::sync::Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        ensure_rustls_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        std::sync::Arc::new(cfg)
    })
    .clone()
}

pub fn http_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .tls_config(build_tls_client_config())
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(timeout_secs))
        .timeout_write(Duration::from_secs(15))
        .timeout(Duration::from_secs(timeout_secs.saturating_add(15)))
        .redirects(5)
        .user_agent(USER_AGENT)
        .build()
}

pub fn http_get(url: &str, max_bytes: usize, timeout_secs: u64) -> Result<Vec<u8>> {
    if !url.starts_with("https://") {
        return Err(AppError::Catalog(format!(
            "разрешён только корректный HTTPS URL: {url}"
        )));
    }
    let agent = http_agent(timeout_secs.max(15));
    let mut last_err = String::new();

    for attempt in 1..=3usize {
        match agent.get(url).call() {
            Ok(response) => {
                let final_url = response.get_url();
                if !final_url.starts_with("https://") {
                    return Err(AppError::Catalog(format!(
                        "редирект на небезопасный протокол запрещён: {final_url}"
                    )));
                }
                if let Some(len_header) = response.header("Content-Length") {
                    if let Ok(declared) = len_header.parse::<usize>() {
                        if declared > max_bytes {
                            return Err(AppError::Catalog(format!(
                                "ответ {url} больше лимита {max_bytes} байт ({declared})"
                            )));
                        }
                    }
                }
                let mut reader = response.into_reader().take((max_bytes + 1) as u64);
                let mut buf = Vec::new();
                if let Err(io_err) = reader.read_to_end(&mut buf) {
                    last_err = format!("{io_err}");
                    if attempt < 3 {
                        thread::sleep(Duration::from_secs((attempt * 2) as u64));
                        continue;
                    }
                    return Err(AppError::Catalog(format!(
                        "ошибка чтения ответа {url}: {last_err}"
                    )));
                }
                if buf.len() > max_bytes {
                    return Err(AppError::Catalog(format!(
                        "ответ {url} больше лимита {max_bytes} байт"
                    )));
                }
                return Ok(buf);
            }
            Err(ureq::Error::Status(code, resp)) => {
                let retryable = code == 408 || code == 429 || (500..=599).contains(&code);
                let retry_delay = resp
                    .header("Retry-After")
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|s| s.min(30))
                    .unwrap_or((attempt * 2) as u64);
                last_err = format!("HTTP {code}");
                if retryable && attempt < 3 {
                    thread::sleep(Duration::from_secs(retry_delay));
                    continue;
                }
                return Err(AppError::Catalog(format!(
                    "HTTP-ошибка при запросе {url}: {last_err}"
                )));
            }
            Err(ureq::Error::Transport(transport)) => {
                let msg = transport.to_string();
                // Не ретраим ошибки TLS-сертификата
                let lower = msg.to_ascii_lowercase();
                if lower.contains("certificate")
                    || lower.contains("handshake") && lower.contains("invalid")
                {
                    return Err(AppError::Catalog(format!(
                        "ошибка проверки TLS для {url}: {msg}"
                    )));
                }
                last_err = msg;
                if attempt < 3 {
                    thread::sleep(Duration::from_secs((attempt * 2) as u64));
                    continue;
                }
            }
        }
    }

    Err(AppError::Catalog(format!(
        "запрос не удался ({url}): {last_err}"
    )))
}

pub fn strip_utf8_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}
