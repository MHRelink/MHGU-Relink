// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors

//! Safe parsing of the JianguoYun WebDAV `PROPFIND` multistatus response.
//!
//! The parser rejects DTDs/entity declarations and NUL bytes, caps the response and
//! list sizes, and only reports hrefs that stay on the fixed origin and inside the
//! requested `/MH存档/<folder>/` collection.

use crate::{folder_path, Error, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::cmp::Ordering;
use std::time::SystemTime;

/// Largest PROPFIND body accepted (the HTTP layer also caps its read).
pub const MAX_XML: usize = 4 * 1024 * 1024;
/// Largest number of file entries parsed from one multistatus response.
pub const MAX_LIST: usize = 4096;
const MAX_HREF: usize = 2048;
const MAX_FIELD: usize = 4096;
const MAX_NAME: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFile {
    pub name: String,
    pub modified: String,
    pub size: i64,
    timestamp: Option<SystemTime>,
}

#[derive(Default)]
struct Entry {
    href: String,
    modified: String,
    size_text: String,
    collection: bool,
}

fn check_safe(body: &[u8]) -> Result<()> {
    if body.len() > MAX_XML {
        return Err(Error::new("云端响应过大。"));
    }
    if body.contains(&0) {
        return Err(Error::new("云端响应包含 NUL 字节。"));
    }
    let mut index = 0;
    while index + 1 < body.len() {
        if body[index] == b'<' && body[index + 1] == b'!' {
            let rest = &body[index + 2..];
            // Comments and CDATA are ordinary markup. Anything else beginning with `<!
            // is a DTD/entity/element declaration, which this parser refuses outright.
            if !(rest.starts_with(b"--") || rest.starts_with(b"[CDATA[")) {
                return Err(Error::new("云端响应包含不允许的 XML 声明。"));
            }
        }
        index += 1;
    }
    Ok(())
}

fn xml_error(error: quick_xml::Error) -> Error {
    Error::new(format!("云端响应 XML 解析失败：{error}"))
}

fn append(field: &mut String, text: &str) -> Result<()> {
    if field.len().saturating_add(text.len()) > MAX_FIELD {
        return Err(Error::new("云端响应字段过长。"));
    }
    field.push_str(text);
    Ok(())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_value(*bytes.get(index + 1)?)?;
            let low = hex_value(*bytes.get(index + 2)?)?;
            decoded.push(high << 4 | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn starts_with_ci(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Return the decoded file name if `href` is on the fixed origin and directly inside
/// `prefix` (the decoded `/dav/MH存档/<folder>/` path).
fn href_name(href: &str, prefix: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty() || href.len() > MAX_HREF {
        return None;
    }
    if href.chars().any(|ch| ch.is_control()) || href.contains('\\') || href.contains('?') || href.contains('#') {
        return None;
    }
    let path = if starts_with_ci(href, "https://") {
        let rest = &href[8..];
        let slash = rest.find('/')?;
        let authority = &rest[..slash];
        if authority.contains('@')
            || !(authority.eq_ignore_ascii_case("dav.jianguoyun.com")
                || authority.eq_ignore_ascii_case("dav.jianguoyun.com:443"))
        {
            return None;
        }
        &rest[slash..]
    } else if starts_with_ci(href, "http://") || href.starts_with("//") {
        return None;
    } else if href.starts_with('/') {
        href
    } else {
        return None;
    };

    let decoded = percent_decode(path)?;
    if decoded.chars().any(|ch| ch.is_control()) || decoded.contains('\\') {
        return None;
    }
    let rest = decoded.strip_prefix(prefix)?;
    if rest.is_empty() || rest.ends_with('/') {
        return None; // the collection itself or a sub-collection
    }
    if rest.contains('/') {
        return None; // nested entry, not a file directly in this folder
    }
    if rest == "." || rest == ".." || rest.len() > MAX_NAME {
        return None;
    }
    Some(rest.to_owned())
}

fn finish_entry(
    entry: Entry,
    prefix: &str,
    files: &mut Vec<RemoteFile>,
    overflow: &mut bool,
) {
    if entry.collection {
        return;
    }
    let Some(name) = href_name(&entry.href, prefix) else {
        return;
    };
    if files.len() >= MAX_LIST {
        *overflow = true;
        return;
    }
    let mut modified = entry.modified.trim().to_owned();
    if modified.chars().count() > 128 {
        modified = modified.chars().take(128).collect();
    }
    let timestamp = httpdate::parse_http_date(&modified).ok();
    let size = entry
        .size_text
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|value| *value >= 0)
        .unwrap_or(0);
    files.push(RemoteFile { name, modified, size, timestamp });
}

/// Verify that `body` is a safe, complete WebDAV multistatus document without extracting
/// entries.
pub fn ensure_multistatus(body: &[u8]) -> Result<()> {
    check_safe(body)?;
    let mut reader = Reader::from_reader(body);
    let mut buffer = Vec::new();
    let mut depth = 0usize;
    let mut root_seen = false;
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(event)) => {
                if depth == 0 {
                    if root_seen || event.local_name().as_ref() != b"multistatus" {
                        return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
                    }
                    root_seen = true;
                }
                depth += 1;
                if depth > 64 {
                    return Err(Error::new("云端响应嵌套过深。"));
                }
            }
            Ok(Event::Empty(event)) => {
                if depth == 0 {
                    if root_seen || event.local_name().as_ref() != b"multistatus" {
                        return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
                    }
                    root_seen = true;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Err(Error::new("云端响应 XML 结构错误。"));
                }
                depth -= 1;
            }
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(Error::new("云端响应包含不允许的 XML 声明。"));
            }
            Ok(_) => {}
            Err(error) => return Err(xml_error(error)),
        }
        buffer.clear();
    }
    if !root_seen || depth != 0 {
        return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
    }
    Ok(())
}

/// Parse a multistatus response for one cloud folder, returning at most `max` files,
/// newest first.
pub fn parse_propfind(body: &[u8], folder: &str, max: usize) -> Result<Vec<RemoteFile>> {
    let prefix = format!("/dav{}/", folder_path(folder)?);
    check_safe(body)?;

    let mut reader = Reader::from_reader(body);
    let mut buffer = Vec::new();
    let mut entry = Entry::default();
    let mut files = Vec::new();
    let mut in_response = false;
    let mut root_seen = false;
    let mut overflow = false;
    let mut text_target = 0u8;
    let mut depth = 0usize;

    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(event)) => {
                if depth == 0 && root_seen {
                    return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
                }
                depth += 1;
                if depth > 64 {
                    return Err(Error::new("云端响应嵌套过深。"));
                }
                let name = event.local_name();
                if !root_seen {
                    if name.as_ref() != b"multistatus" {
                        return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
                    }
                    root_seen = true;
                }
                match name.as_ref() {
                    b"response" => {
                        if in_response {
                            return Err(Error::new("云端响应中的 response 嵌套无效。"));
                        }
                        entry = Entry::default();
                        in_response = true;
                    }
                    b"href" if in_response => text_target = 1,
                    b"getlastmodified" if in_response => text_target = 2,
                    b"getcontentlength" if in_response => text_target = 3,
                    b"collection" if in_response => entry.collection = true,
                    _ => {}
                }
            }
            Ok(Event::Empty(event)) => {
                let name = event.local_name();
                if depth == 0 && root_seen {
                    return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
                }
                if !root_seen {
                    if name.as_ref() != b"multistatus" {
                        return Err(Error::new("云端响应不是 WebDAV 多状态响应。"));
                    }
                    root_seen = true;
                }
                if in_response && name.as_ref() == b"collection" {
                    entry.collection = true;
                }
            }
            Ok(Event::End(event)) => {
                depth = depth.saturating_sub(1);
                let name = event.local_name();
                match name.as_ref() {
                    b"href" if text_target == 1 => text_target = 0,
                    b"getlastmodified" if text_target == 2 => text_target = 0,
                    b"getcontentlength" if text_target == 3 => text_target = 0,
                    b"response" if in_response => {
                        finish_entry(std::mem::take(&mut entry), &prefix, &mut files, &mut overflow);
                        in_response = false;
                        text_target = 0;
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(text)) => {
                if text_target != 0 {
                    let value = text.unescape().map_err(xml_error)?;
                    let target = match text_target {
                        1 => &mut entry.href,
                        2 => &mut entry.modified,
                        _ => &mut entry.size_text,
                    };
                    append(target, &value)?;
                }
            }
            Ok(Event::CData(text)) => {
                if text_target != 0 {
                    let value = std::str::from_utf8(&*text)
                        .map_err(|_| Error::new("云端响应的 CDATA 不是有效 UTF-8。"))?;
                    let target = match text_target {
                        1 => &mut entry.href,
                        2 => &mut entry.modified,
                        _ => &mut entry.size_text,
                    };
                    append(target, value)?;
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(Error::new("云端响应包含不允许的 XML 声明。"));
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => return Err(xml_error(error)),
        }
        buffer.clear();
    }

    if in_response || !root_seen || depth != 0 {
        return Err(Error::new("云端响应不完整。"));
    }
    if overflow {
        return Err(Error::new("云端存档数量超过上限。"));
    }
    files.sort_by(|left, right| match (left.timestamp, right.timestamp) {
        (Some(left), Some(right)) => right.cmp(&left),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    });
    files.truncate(max.min(MAX_LIST));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/old.zip</D:href>
    <D:propstat><D:prop>
      <D:getlastmodified>Sat, 01 Nov 2025 10:00:00 GMT</D:getlastmodified>
      <D:getcontentlength>100</D:getcontentlength>
      <D:resourcetype/>
    </D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>https://dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHGU/new%20save.zip</D:href>
    <D:propstat><D:prop>
      <D:getlastmodified>Sun, 29 Nov 2026 10:00:00 GMT</D:getlastmodified>
      <D:getcontentlength>200</D:getcontentlength>
      <D:resourcetype/>
    </D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/a&amp;b.zip</D:href>
    <D:propstat><D:prop><D:getcontentlength>300</D:getcontentlength></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;

    fn names(files: &[RemoteFile]) -> Vec<&str> {
        files.iter().map(|file| file.name.as_str()).collect()
    }

    #[test]
    fn parses_files_newest_first_and_skips_the_collection() {
        let files = parse_propfind(GOOD.as_bytes(), "MHGU", 10).unwrap();
        assert_eq!(names(&files), vec!["new save.zip", "old.zip", "a&b.zip"]);
        assert_eq!(files[0].size, 200);
        assert_eq!(files[1].size, 100);
        assert_eq!(files[2].size, 300);
        assert_eq!(files[0].modified, "Sun, 29 Nov 2026 10:00:00 GMT");
    }

    #[test]
    fn max_limits_the_returned_list() {
        let files = parse_propfind(GOOD.as_bytes(), "MHGU", 1).unwrap();
        assert_eq!(names(&files), vec!["new save.zip"]);
        assert!(parse_propfind(GOOD.as_bytes(), "MHGU", 0).unwrap().is_empty());
    }

    #[test]
    fn other_origins_folders_and_nested_paths_are_skipped() {
        let xml = r#"<multistatus xmlns="DAV:">
          <response><href>https://evil.example/dav/MH%E5%AD%98%E6%A1%A3/MHGU/evil.zip</href></response>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHXX/other.zip</href></response>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/%2e%2e/escape.zip</href></response>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/sub/nested.zip</href></response>
          <response><href>http://dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHGU/plain.zip</href></response>
          <response><href>//dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHGU/relative.zip</href></response>
          <response><href>relative.zip</href></response>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/ok.zip</href></response>
        </multistatus>"#;
        let files = parse_propfind(xml.as_bytes(), "MHGU", 10).unwrap();
        assert_eq!(names(&files), vec!["ok.zip"]);
    }

    #[test]
    fn invalid_percent_encoding_and_control_characters_are_skipped() {
        let xml = r#"<multistatus>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/%zz.zip</href></response>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/%00.zip</href></response>
          <response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/ok.zip</href></response>
        </multistatus>"#;
        let files = parse_propfind(xml.as_bytes(), "MHGU", 10).unwrap();
        assert_eq!(names(&files), vec!["ok.zip"]);
    }

    #[test]
    fn explicit_default_https_port_is_the_same_origin() {
        let xml = r#"<multistatus>
          <response><href>https://dav.jianguoyun.com:443/dav/MH%E5%AD%98%E6%A1%A3/MHGU/port.zip</href></response>
          <response><href>https://dav.jianguoyun.com:444/dav/MH%E5%AD%98%E6%A1%A3/MHGU/other.zip</href></response>
        </multistatus>"#;
        let files = parse_propfind(xml.as_bytes(), "MHGU", 10).unwrap();
        assert_eq!(names(&files), vec!["port.zip"]);
    }

    #[test]
    fn entities_are_unescaped_in_text() {
        let files = parse_propfind(GOOD.as_bytes(), "MHGU", 10).unwrap();
        assert!(files.iter().any(|file| file.name == "a&b.zip"));
    }

    #[test]
    fn dtds_and_entity_declarations_are_rejected() {
        let xml = br#"<!DOCTYPE x [<!ENTITY boom "boom">]><multistatus><response><href>x</href></response></multistatus>"#;
        assert!(parse_propfind(xml, "MHGU", 10).unwrap_err().message().contains("声明"));
        let xml = br#"<multistatus><!ENTITY boom "x"></multistatus>"#;
        assert!(parse_propfind(xml, "MHGU", 10).unwrap_err().message().contains("声明"));
    }

    #[test]
    fn nul_bytes_are_rejected() {
        let xml = b"<multistatus>\0</multistatus>";
        assert!(parse_propfind(xml, "MHGU", 10).unwrap_err().message().contains("NUL"));
    }

    #[test]
    fn oversized_responses_are_rejected_before_parsing() {
        let body = vec![b' '; MAX_XML + 1];
        assert!(parse_propfind(&body, "MHGU", 10).unwrap_err().message().contains("过大"));
        assert!(ensure_multistatus(&body).unwrap_err().message().contains("过大"));
    }

    #[test]
    fn malformed_or_unfinished_xml_is_rejected() {
        assert!(parse_propfind(b"<multistatus><response>", "MHGU", 1).is_err());
        assert!(parse_propfind(b"not xml", "MHGU", 1).is_err());
        assert!(parse_propfind(b"<notmultistatus/>", "MHGU", 1).is_err());
    }

    #[test]
    fn invalid_folder_is_rejected() {
        assert!(parse_propfind(GOOD.as_bytes(), "OTHER", 1).is_err());
    }

    #[test]
    fn ensure_multistatus_checks_the_root_element() {
        ensure_multistatus(GOOD.as_bytes()).unwrap();
        ensure_multistatus(b"<multistatus/>").unwrap();
        assert!(ensure_multistatus(b"<html/>").is_err());
        assert!(ensure_multistatus(b"<multistatus><response>").is_err());
        assert!(ensure_multistatus(b"<multistatus></multistatus><extra/>").is_err());
    }

    #[test]
    fn percent_decode_handles_utf8() {
        assert_eq!(percent_decode("a%20b").unwrap(), "a b");
        assert_eq!(percent_decode("%E6%A1%A3").unwrap(), "档");
        assert!(percent_decode("%E6").is_none());
        assert!(percent_decode("%zz").is_none());
    }

    #[test]
    fn too_many_files_are_rejected() {
        let mut xml = String::from("<multistatus>");
        for index in 0..=MAX_LIST {
            xml.push_str(&format!(
                "<response><href>/dav/MH%E5%AD%98%E6%A1%A3/MHGU/{index}.zip</href></response>"
            ));
        }
        xml.push_str("</multistatus>");
        let error = parse_propfind(xml.as_bytes(), "MHGU", 10).unwrap_err();
        assert!(error.message().contains("上限"), "{}", error.message());
    }
}
