use std::collections::BTreeMap;

use crate::error::{AppError, Result};

const QVARIANT_MAP: u32 = 8;
const QSTRING: u32 = 10;
const QSTRING_LIST: u32 = 11;
const MAX_QSTRING_BYTES: usize = 131_072;
const MAX_MAP_ENTRIES: usize = 8_192;
const MAX_LIST_VALUES: usize = 4_096;

fn write_u32_be(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn read_u32_be(data: &[u8], offset: &mut usize) -> Result<u32> {
    let Some(slice) = data.get(*offset..*offset + 4) else {
        return Err(AppError::Update(
            "Unexpected end of QDataStream".to_string(),
        ));
    };
    *offset += 4;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn write_qstring(out: &mut Vec<u8>, value: &str) -> Result<()> {
    let units: Vec<u16> = value.encode_utf16().collect();
    let byte_len = units
        .len()
        .checked_mul(2)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| AppError::Update("QString too long".to_string()))?;
    write_u32_be(out, byte_len);
    for u in units {
        out.extend_from_slice(&u.to_be_bytes());
    }
    Ok(())
}

fn read_qstring(data: &[u8], offset: &mut usize) -> Result<String> {
    let raw_len = read_u32_be(data, offset)?;
    if raw_len == u32::MAX {
        return Ok(String::new());
    }
    let len = raw_len as usize;
    if (len & 1) != 0 || len > MAX_QSTRING_BYTES || *offset + len > data.len() {
        return Err(AppError::Update("Invalid QString length".to_string()));
    }
    let slice = &data[*offset..*offset + len];
    *offset += len;
    let mut units = Vec::with_capacity(len / 2);
    for pair in slice.chunks_exact(2) {
        units.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    String::from_utf16(&units)
        .map_err(|_| AppError::Update("Invalid UTF-16 in QString".to_string()))
}

/// Кодирует `QVariantMap<QString, QStringList>` в сырой поток `QDataStream::Qt_4_0`.
pub fn encode_qvariant_map_stream(map: &BTreeMap<String, Vec<String>>) -> Result<Vec<u8>> {
    // Сортировка строго по UTF-16 code units (совпадает с C# StringComparer.Ordinal и Qt QString::operator<).
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));

    let mut out = Vec::with_capacity(8 + keys.len() * 32);
    write_u32_be(&mut out, QVARIANT_MAP);
    let count = u32::try_from(keys.len())
        .map_err(|_| AppError::Update("Too many QVariantMap entries".to_string()))?;
    write_u32_be(&mut out, count);

    for key in keys {
        write_qstring(&mut out, key)?;
        write_u32_be(&mut out, QSTRING_LIST);
        let values = &map[key];
        let val_count = u32::try_from(values.len())
            .map_err(|_| AppError::Update("Too many QStringList items".to_string()))?;
        write_u32_be(&mut out, val_count);
        for v in values {
            write_qstring(&mut out, v)?;
        }
    }
    Ok(out)
}

/// Декодирует сырой поток `QDataStream::Qt_4_0` в `BTreeMap<String, Vec<String>>`.
pub fn decode_qvariant_map_stream(payload: &[u8]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut offset = 0usize;
    let root_type = read_u32_be(payload, &mut offset)?;
    if root_type != QVARIANT_MAP {
        return Err(AppError::Update("Root QVariant is not a map".to_string()));
    }
    let count = read_u32_be(payload, &mut offset)? as usize;
    if count > MAX_MAP_ENTRIES {
        return Err(AppError::Update("Too many ExceptSites entries".to_string()));
    }
    let mut result = BTreeMap::new();
    for _ in 0..count {
        let key = read_qstring(payload, &mut offset)?;
        let vtype = read_u32_be(payload, &mut offset)?;
        let mut values = Vec::new();
        if vtype == QSTRING {
            values.push(read_qstring(payload, &mut offset)?);
        } else if vtype == QSTRING_LIST {
            let val_count = read_u32_be(payload, &mut offset)? as usize;
            if val_count > MAX_LIST_VALUES {
                return Err(AppError::Update(
                    "Too many values for ExceptSites entry".to_string(),
                ));
            }
            for _ in 0..val_count {
                values.push(read_qstring(payload, &mut offset)?);
            }
        } else {
            return Err(AppError::Update(format!(
                "Unsupported QVariant type in ExceptSites: {vtype}"
            )));
        }
        if result.insert(key, values).is_some() {
            return Err(AppError::Update("Duplicate ExceptSites key".to_string()));
        }
    }
    if offset != payload.len() {
        return Err(AppError::Update(
            "Trailing data in ExceptSites QVariantMap".to_string(),
        ));
    }
    Ok(result)
}

/// Windows Registry (`REG_BINARY`): UTF-16LE строка `"@Variant(<latin1-bytes>)"` без финального NUL.
pub fn encode_windows_registry_variant(map: &BTreeMap<String, Vec<String>>) -> Result<Vec<u8>> {
    let payload = encode_qvariant_map_stream(map)?;
    let mut out = Vec::with_capacity((payload.len() + 10) * 2);
    for unit in "@Variant("
        .encode_utf16()
        .chain(payload.iter().map(|&b| u16::from(b)))
        .chain(std::iter::once(u16::from(b')')))
    {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(out)
}

pub fn decode_windows_registry_variant(
    registry_data: &[u8],
) -> Result<BTreeMap<String, Vec<String>>> {
    if registry_data.is_empty() {
        return Ok(BTreeMap::new());
    }
    if (registry_data.len() & 1) != 0 {
        return Err(AppError::Update(
            "Invalid UTF-16 registry value".to_string(),
        ));
    }
    let mut units = Vec::with_capacity(registry_data.len() / 2);
    for pair in registry_data.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    let prefix: Vec<u16> = "@Variant(".encode_utf16().collect();
    let suffix = u16::from(b')');
    if units.len() < prefix.len() + 1
        || !units.starts_with(&prefix)
        || units.last().copied() != Some(suffix)
    {
        return Err(AppError::Update(
            "ExceptSites is not a Qt @Variant value".to_string(),
        ));
    }
    let inner = &units[prefix.len()..units.len() - 1];
    let mut payload = Vec::with_capacity(inner.len());
    for &u in inner {
        if u > 255 {
            return Err(AppError::Update("Invalid byte in Qt wrapper".to_string()));
        }
        payload.push(u as u8);
    }
    decode_qvariant_map_stream(&payload)
}

/// Самопроверка по эталонным векторам Qt 6 из Windows QSettings (`Assert-QtCodec`).
pub fn assert_qt_codec() -> Result<()> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let mut fixture = BTreeMap::new();
    fixture.insert("198.51.100.20/32".to_string(), Vec::new());
    fixture.insert("203.0.113.100/32".to_string(), Vec::new());
    let expected = "QABWAGEAcgBpAGEAbgB0ACgAAAAAAAAACAAAAAAAAAACAAAAAAAAACAAAAAxAAAAOQAAADgAAAAuAAAANQAAADEAAAAuAAAAMQAAADAAAAAwAAAALgAAADIAAAAwAAAALwAAADMAAAAyAAAAAAAAAAsAAAAAAAAAAAAAAAAAAAAgAAAAMgAAADAAAAAzAAAALgAAADAAAAAuAAAAMQAAADEAAAAzAAAALgAAADEAAAAwAAAAMAAAAC8AAAAzAAAAMgAAAAAAAAALAAAAAAAAAAAAKQA=";
    let encoded = encode_windows_registry_variant(&fixture)?;
    if STANDARD.encode(&encoded) != expected {
        return Err(AppError::Update(
            "Qt QVariantMap codec self-test failed (empty values fixture)".to_string(),
        ));
    }
    let decoded = decode_windows_registry_variant(&encoded)?;
    if decoded != fixture {
        return Err(AppError::Update(
            "Qt QVariantMap codec round-trip failed".to_string(),
        ));
    }

    let mut manual_fixture = BTreeMap::new();
    manual_fixture.insert("203.0.113.100/32".to_string(), Vec::new());
    manual_fixture.insert("example.com".to_string(), vec!["198.51.100.7".to_string()]);
    let manual_expected = "QABWAGEAcgBpAGEAbgB0ACgAAAAAAAAACAAAAAAAAAACAAAAAAAAACAAAAAyAAAAMAAAADMAAAAuAAAAMAAAAC4AAAAxAAAAMQAAADMAAAAuAAAAMQAAADAAAAAwAAAALwAAADMAAAAyAAAAAAAAAAsAAAAAAAAAAAAAAAAAAAAWAAAAZQAAAHgAAABhAAAAbQAAAHAAAABsAAAAZQAAAC4AAABjAAAAbwAAAG0AAAAAAAAACwAAAAAAAAABAAAAAAAAABgAAAAxAAAAOQAAADgAAAAuAAAANQAAADEAAAAuAAAAMQAAADAAAAAwAAAALgAAADcAKQA=";
    let manual_encoded = encode_windows_registry_variant(&manual_fixture)?;
    if STANDARD.encode(&manual_encoded) != manual_expected {
        return Err(AppError::Update(
            "Qt QVariantMap manual-entry fixture failed".to_string(),
        ));
    }
    let manual_decoded = decode_windows_registry_variant(&manual_encoded)?;
    if manual_decoded != manual_fixture {
        return Err(AppError::Update(
            "Qt QVariantMap manual-entry round-trip failed".to_string(),
        ));
    }

    // Linux INI round-trip
    let ini_encoded = encode_linux_ini_variant(&manual_fixture)?;
    let ini_decoded = decode_linux_ini_variant(&ini_encoded)?;
    if ini_decoded != manual_fixture {
        return Err(AppError::Update(
            "Qt INI @Variant round-trip failed".to_string(),
        ));
    }

    Ok(())
}

// --- Linux Qt 6 QSettings IniFormat (@Variant + surgical INI patcher) --------

/// Экранирует `@Variant(...)` по правилам `QSettingsPrivate::iniEscapedString` (Qt 6 `qsettings.cpp`).
pub fn encode_linux_ini_variant(map: &BTreeMap<String, Vec<String>>) -> Result<String> {
    let stream = encode_qvariant_map_stream(map)?;
    let mut raw = Vec::with_capacity(stream.len() + 10);
    raw.extend_from_slice(b"@Variant(");
    raw.extend_from_slice(&stream);
    raw.push(b')');

    let needs_quotes = raw.iter().any(|&b| matches!(b, b';' | b',' | b'=' | b'#'))
        || raw.first().is_some_and(|b| b.is_ascii_whitespace())
        || raw.last().is_some_and(|b| b.is_ascii_whitespace());

    let mut escaped = String::with_capacity(raw.len() * 2 + 4);
    if needs_quotes {
        escaped.push('"');
    }

    let mut prev_was_hex_escape = false;
    for &b in &raw {
        match b {
            0x00 => {
                escaped.push_str("\\0");
                prev_was_hex_escape = false;
            }
            0x07 => {
                escaped.push_str("\\a");
                prev_was_hex_escape = false;
            }
            0x08 => {
                escaped.push_str("\\b");
                prev_was_hex_escape = false;
            }
            0x09 => {
                escaped.push_str("\\t");
                prev_was_hex_escape = false;
            }
            0x0A => {
                escaped.push_str("\\n");
                prev_was_hex_escape = false;
            }
            0x0B => {
                escaped.push_str("\\v");
                prev_was_hex_escape = false;
            }
            0x0C => {
                escaped.push_str("\\f");
                prev_was_hex_escape = false;
            }
            0x0D => {
                escaped.push_str("\\r");
                prev_was_hex_escape = false;
            }
            b'"' => {
                escaped.push_str("\\\"");
                prev_was_hex_escape = false;
            }
            b'\\' => {
                escaped.push_str("\\\\");
                prev_was_hex_escape = false;
            }
            _ if !(0x20..0x7F).contains(&b) || (prev_was_hex_escape && b.is_ascii_hexdigit()) => {
                escaped.push_str(&format!("\\x{b:x}"));
                prev_was_hex_escape = true;
            }
            _ => {
                escaped.push(b as char);
                prev_was_hex_escape = false;
            }
        }
    }

    if needs_quotes {
        escaped.push('"');
    }
    Ok(escaped)
}

pub fn decode_linux_ini_variant(raw_value: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let inner_text = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    let bytes_src = inner_text.as_bytes();
    let mut unescaped = Vec::with_capacity(bytes_src.len());
    let mut i = 0usize;
    while i < bytes_src.len() {
        let ch = bytes_src[i];
        if ch != b'\\' || i + 1 >= bytes_src.len() {
            unescaped.push(ch);
            i += 1;
            continue;
        }
        i += 1;
        match bytes_src[i] {
            b'0' => {
                unescaped.push(0x00);
                i += 1;
            }
            b'a' => {
                unescaped.push(0x07);
                i += 1;
            }
            b'b' => {
                unescaped.push(0x08);
                i += 1;
            }
            b't' => {
                unescaped.push(0x09);
                i += 1;
            }
            b'n' => {
                unescaped.push(0x0A);
                i += 1;
            }
            b'v' => {
                unescaped.push(0x0B);
                i += 1;
            }
            b'f' => {
                unescaped.push(0x0C);
                i += 1;
            }
            b'r' => {
                unescaped.push(0x0D);
                i += 1;
            }
            b'"' => {
                unescaped.push(b'"');
                i += 1;
            }
            b'\\' => {
                unescaped.push(b'\\');
                i += 1;
            }
            b'x' => {
                i += 1;
                let start = i;
                let mut val = 0u32;
                while i < bytes_src.len() && bytes_src[i].is_ascii_hexdigit() {
                    let digit = match bytes_src[i] {
                        b'0'..=b'9' => (bytes_src[i] - b'0') as u32,
                        b'a'..=b'f' => (bytes_src[i] - b'a' + 10) as u32,
                        b'A'..=b'F' => (bytes_src[i] - b'A' + 10) as u32,
                        _ => unreachable!(),
                    };
                    val = val.saturating_mul(16).saturating_add(digit);
                    i += 1;
                }
                if i == start || val > 255 {
                    return Err(AppError::Update(
                        "Invalid \\x escape in Qt INI @Variant".to_string(),
                    ));
                }
                unescaped.push(val as u8);
            }
            other => {
                unescaped.push(other);
                i += 1;
            }
        }
    }

    if !unescaped.starts_with(b"@Variant(") || unescaped.last() != Some(&b')') {
        return Err(AppError::Update(
            "ExceptSites in INI is not a Qt @Variant value".to_string(),
        ));
    }
    let payload = &unescaped[9..unescaped.len() - 1];
    decode_qvariant_map_stream(payload)
}

/// Читает ключ внутри секции `[section]` Qt INI-файла (без разрушения структуры файла).
pub fn read_qt_ini_value(ini_text: &str, section: &str, key: &str) -> Option<String> {
    let mut current_section = "";
    let prefix_inline = format!("{section}\\{key}");
    for raw_line in ini_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = &trimmed[1..trimmed.len() - 1];
            continue;
        }
        if let Some((k, v)) = raw_line.split_once('=') {
            let k_trim = k.trim();
            if (current_section == section && k_trim == key)
                || (current_section == "General" && k_trim == prefix_inline)
            {
                return Some(v.trim_end_matches('\r').trim().to_string());
            }
        }
    }
    None
}

/// Хирургически обновляет или вставляет ключи внутри секции `[section]` Qt INI-файла,
/// полностью сохраняя все прочие секции (`[Servers]`, комментарии, порядок строк и переносы).
pub fn patch_qt_ini_section(
    ini_text: &str,
    section: &str,
    updates: &[(&str, Option<&str>)],
) -> String {
    let eol = if ini_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut current_section = String::new();
    let mut found_section = false;
    let mut applied: Vec<bool> = vec![false; updates.len()];

    let flush_remaining_in_section = |out: &mut Vec<String>, applied_flags: &mut [bool]| {
        for (idx, &(k, v_opt)) in updates.iter().enumerate() {
            if !applied_flags[idx] {
                if let Some(val) = v_opt {
                    out.push(format!("{k}={val}"));
                }
                applied_flags[idx] = true;
            }
        }
    };

    for raw_line in ini_text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if current_section == section {
                flush_remaining_in_section(&mut out_lines, &mut applied);
            }
            current_section = trimmed[1..trimmed.len() - 1].to_string();
            if current_section == section {
                found_section = true;
            }
            out_lines.push(line.to_string());
            continue;
        }

        if current_section == section && !trimmed.starts_with(';') && !trimmed.starts_with('#') {
            if let Some((k, _)) = line.split_once('=') {
                let k_trim = k.trim();
                if let Some(pos) = updates.iter().position(|&(uk, _)| uk == k_trim) {
                    if !applied[pos] {
                        if let Some(new_val) = updates[pos].1 {
                            out_lines.push(format!("{k_trim}={new_val}"));
                        }
                        applied[pos] = true;
                    }
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
    }

    // Убираем пустой финальный элемент после завершающего `\n`, чтобы не плодить пустые строки.
    if ini_text.ends_with('\n') && out_lines.last().is_some_and(|s| s.is_empty()) {
        out_lines.pop();
    }

    if current_section == section {
        flush_remaining_in_section(&mut out_lines, &mut applied);
    } else if !found_section && updates.iter().any(|(_, v)| v.is_some()) {
        if !out_lines.is_empty() && !out_lines.last().unwrap().is_empty() {
            out_lines.push(String::new());
        }
        out_lines.push(format!("[{section}]"));
        flush_remaining_in_section(&mut out_lines, &mut applied);
    }

    let mut joined = out_lines.join(eol);
    joined.push_str(eol);
    joined
}
