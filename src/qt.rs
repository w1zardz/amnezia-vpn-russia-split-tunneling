use std::collections::BTreeMap;

use crate::error::{AppError, Result};
use crate::util::strip_utf8_bom;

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

    // Linux INI round-trip + защита от склейки `\0` с цифрами в восьмеричный escape Qt 6 (`StOctEscape`).
    let ini_encoded = encode_linux_ini_variant(&manual_fixture)?;
    if ini_encoded.contains("\\02") || ini_encoded.contains("\\01") || ini_encoded.contains("\\00")
    {
        return Err(AppError::Update(
            "Qt INI @Variant encoder emitted ambiguous octal sequence after \\0".to_string(),
        ));
    }
    let ini_decoded = decode_linux_ini_variant(&ini_encoded)?;
    if ini_decoded != manual_fixture {
        return Err(AppError::Update(
            "Qt INI @Variant round-trip failed".to_string(),
        ));
    }

    Ok(())
}

// --- Linux Qt 6 QSettings IniFormat (@Variant + surgical INI patcher) --------

/// Экранирует `@Variant(...)` 1-в-1 по правилам `QSettingsPrivate::iniEscapedString` (Qt 6 `qsettings.cpp`).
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

    let mut escape_next_if_digit = false;
    for &b in &raw {
        if escape_next_if_digit && b.is_ascii_hexdigit() {
            escaped.push_str(&format!("\\x{b:x}"));
            continue;
        }
        escape_next_if_digit = false;

        match b {
            0x00 => {
                escaped.push_str("\\0");
                // КРИТИЧНО: в Qt 6 `iniUnescapedStringList` `\0` запускает `StOctEscape` (`0..7`),
                // поэтому любая следующая hex-цифра обязана экранироваться как `\x..`!
                escape_next_if_digit = true;
            }
            0x07 => escaped.push_str("\\a"),
            0x08 => escaped.push_str("\\b"),
            0x09 => escaped.push_str("\\t"),
            0x0A => escaped.push_str("\\n"),
            0x0B => escaped.push_str("\\v"),
            0x0C => escaped.push_str("\\f"),
            0x0D => escaped.push_str("\\r"),
            b'"' => escaped.push_str("\\\""),
            b'\\' => escaped.push_str("\\\\"),
            _ if !(0x20..0x7F).contains(&b) => {
                escaped.push_str(&format!("\\x{b:x}"));
                escape_next_if_digit = true;
            }
            _ => escaped.push(b as char),
        }
    }

    if needs_quotes {
        escaped.push('"');
    }
    Ok(escaped)
}

/// Декодирует строку `@Variant(...)` по автомату `QSettingsPrivate::iniUnescapedStringList`
/// + `QSettingsPrivate::stringToVariant` (Qt 6 `qsettings.cpp`).
pub fn decode_linux_ini_variant(raw_value: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let bytes = raw_value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= bytes.len() {
        return Ok(BTreeMap::new());
    }

    let mut unescaped: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut in_quoted_string = false;
    let mut current_value_is_quoted = false;
    let mut chop_limit = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let next_char = raw_value[i..].chars().next().unwrap();
                i += next_char.len_utf8();
                if !next_char.is_ascii() {
                    // Неизвестный не-ASCII `\c` в Qt 6 пропускается по целому символу без нарушения границ UTF-8.
                    chop_limit = unescaped.len();
                    continue;
                }
                let ch = next_char as u8;
                let mapped = match ch {
                    b'a' => Some(0x07u8),
                    b'b' => Some(0x08u8),
                    b'f' => Some(0x0Cu8),
                    b'n' => Some(0x0Au8),
                    b'r' => Some(0x0Du8),
                    b't' => Some(0x09u8),
                    b'v' => Some(0x0Bu8),
                    b'"' => Some(b'"'),
                    b'?' => Some(b'?'),
                    b'\'' => Some(b'\''),
                    b'\\' => Some(b'\\'),
                    _ => None,
                };
                if let Some(code) = mapped {
                    unescaped.push(code);
                    chop_limit = unescaped.len();
                    continue;
                }

                if ch == b'x' {
                    let start = i;
                    let mut escape_val: u32 = 0;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        let digit = match bytes[i] {
                            b'0'..=b'9' => (bytes[i] - b'0') as u32,
                            b'a'..=b'f' => (bytes[i] - b'a' + 10) as u32,
                            b'A'..=b'F' => (bytes[i] - b'A' + 10) as u32,
                            _ => unreachable!(),
                        };
                        escape_val = escape_val.saturating_mul(16).saturating_add(digit);
                        i += 1;
                    }
                    if i == start || escape_val > 255 {
                        return Err(AppError::Update(
                            "Invalid \\x escape in Qt INI @Variant".to_string(),
                        ));
                    }
                    unescaped.push(escape_val as u8);
                    chop_limit = unescaped.len();
                } else if matches!(ch, b'0'..=b'7') {
                    let mut escape_val: u32 = (ch - b'0') as u32;
                    while i < bytes.len() && matches!(bytes[i], b'0'..=b'7') {
                        escape_val = escape_val
                            .saturating_mul(8)
                            .saturating_add((bytes[i] - b'0') as u32);
                        i += 1;
                    }
                    if escape_val > 255 {
                        return Err(AppError::Update(
                            "Invalid octal escape in Qt INI @Variant".to_string(),
                        ));
                    }
                    unescaped.push(escape_val as u8);
                    chop_limit = unescaped.len();
                } else if matches!(ch, b'\n' | b'\r') {
                    if i < bytes.len() && matches!(bytes[i], b'\n' | b'\r') && bytes[i] != ch {
                        i += 1;
                    }
                    chop_limit = unescaped.len();
                } else {
                    // Неизвестный `\c` в Qt 6 пропускается, сдвигая chopLimit.
                    chop_limit = unescaped.len();
                }
            }
            b'"' => {
                i += 1;
                current_value_is_quoted = true;
                in_quoted_string = !in_quoted_string;
                if !in_quoted_string {
                    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                        i += 1;
                    }
                    chop_limit = unescaped.len();
                }
            }
            b',' if !in_quoted_string => {
                return Err(AppError::Update(
                    "Unquoted comma in Qt INI @Variant (parsed as QStringList)".to_string(),
                ));
            }
            _ => {
                let mut j = i + 1;
                while j < bytes.len() {
                    let b = bytes[j];
                    if b == b'\\' || b == b'"' || (!in_quoted_string && b == b',') {
                        break;
                    }
                    j += 1;
                }
                let chunk = &raw_value[i..j];
                for ch in chunk.chars() {
                    let cp = ch as u32;
                    if cp > 0xFF {
                        return Err(AppError::Update(
                            "Non-Latin1 character in Qt INI @Variant".to_string(),
                        ));
                    }
                    unescaped.push(cp as u8);
                }
                i = j;
            }
        }
    }

    if in_quoted_string {
        return Err(AppError::Update(
            "Unterminated quote in Qt INI @Variant".to_string(),
        ));
    }
    if !current_value_is_quoted {
        while unescaped.len() > chop_limit
            && matches!(unescaped.last().copied(), Some(b' ' | b'\t'))
        {
            unescaped.pop();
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

fn strip_unquoted_ini_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'"' => in_quotes = !in_quotes,
            b';' if !in_quotes => return &value[..i],
            _ => {}
        }
        i += 1;
    }
    value
}

/// Распознаёт заголовок секции Qt INI `[Section]` даже при наличии завершающего `;`-комментария.
pub fn parse_qt_ini_section_header(trimmed_line: &str) -> Option<&str> {
    if !trimmed_line.starts_with('[') {
        return None;
    }
    let without_comment = strip_unquoted_ini_comment(trimmed_line).trim_end();
    if without_comment.len() >= 2 && without_comment.ends_with(']') {
        Some(without_comment[1..without_comment.len() - 1].trim())
    } else {
        None
    }
}

/// Декодирует `%XX`-экранирование имени ключа Qt QSettings INI (`Conf%5CrouteMode` -> `Conf\routeMode`).
pub fn unescape_qt_ini_key(raw_key: &str) -> String {
    let bytes = raw_key.as_bytes();
    if !bytes.contains(&b'%') {
        return raw_key.to_string();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw_key.to_string())
}

/// Читает ключ внутри секции `[section]` Qt INI-файла (без разрушения структуры файла).
/// Поздние записи и явная секция `[section]` перекрывают ранние записи из `[General]`.
pub fn read_qt_ini_value(ini_text: &str, section: &str, key: &str) -> Option<String> {
    let ini_text = strip_utf8_bom(ini_text);
    let mut current_section = "";
    let prefix_backslash = format!("{section}\\{key}");
    let prefix_slash = format!("{section}/{key}");
    let mut from_general: Option<String> = None;
    let mut from_section: Option<String> = None;

    for raw_line in ini_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if let Some(sec) = parse_qt_ini_section_header(trimmed) {
            current_section = sec;
            continue;
        }
        if let Some((k, v)) = raw_line.split_once('=') {
            let k_decoded = unescape_qt_ini_key(k.trim());
            let in_general =
                current_section.is_empty() || current_section.eq_ignore_ascii_case("General");
            if current_section == section && k_decoded == key {
                let clean = strip_unquoted_ini_comment(v.trim_end_matches('\r')).trim();
                from_section = Some(clean.to_string());
            } else if in_general && (k_decoded == prefix_backslash || k_decoded == prefix_slash) {
                let clean = strip_unquoted_ini_comment(v.trim_end_matches('\r')).trim();
                from_general = Some(clean.to_string());
            }
        }
    }
    from_section.or(from_general)
}

/// Хирургически обновляет или вставляет ключи внутри секции `[section]` Qt INI-файла,
/// полностью сохраняя все прочие секции (`[Servers]`, комментарии, порядок строк и переносы)
/// и очищая устаревшие дубликаты `Section\key` из `[General]`.
pub fn patch_qt_ini_section(
    ini_text: &str,
    section: &str,
    updates: &[(&str, Option<&str>)],
) -> String {
    let ini_text = strip_utf8_bom(ini_text);
    let eol = if ini_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut current_section = String::new();
    let mut found_section = false;
    let mut applied: Vec<bool> = vec![false; updates.len()];
    let is_non_general_target = !section.eq_ignore_ascii_case("General");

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
        if let Some(sec) = parse_qt_ini_section_header(trimmed) {
            if current_section == section {
                flush_remaining_in_section(&mut out_lines, &mut applied);
            }
            current_section = sec.to_string();
            if current_section == section {
                found_section = true;
            }
            out_lines.push(line.to_string());
            continue;
        }

        if !trimmed.starts_with(';') && !trimmed.starts_with('#') {
            if let Some((k, _)) = line.split_once('=') {
                let k_trim = k.trim();
                let k_decoded = unescape_qt_ini_key(k_trim);
                let in_general =
                    current_section.is_empty() || current_section.eq_ignore_ascii_case("General");
                if is_non_general_target
                    && in_general
                    && updates.iter().any(|&(uk, _)| {
                        k_decoded == format!("{section}\\{uk}")
                            || k_decoded == format!("{section}/{uk}")
                    })
                {
                    // Удаляем устаревший дубликат `Section\key` из `[General]`, чтобы не конфликтовал с `[Section]`.
                    continue;
                }
                if current_section == section {
                    if let Some(pos) = updates.iter().position(|&(uk, _)| uk == k_decoded) {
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
