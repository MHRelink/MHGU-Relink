// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors

//! Blocking JianguoYun WebDAV operations: test, list, upload, download.
//!
//! The client is deliberately small: Basic auth over the fixed HTTPS origin, no
//! redirects, `Accept-Encoding: identity`, bounded response reads, and a 180-second
//! deadline for the whole user operation.

use crate::xml::RemoteFile;
use crate::{convert, folder_path, save, xml, zip, Error, Result, DAV_ROOT, FOLDER_XX};
use base64::Engine as _;
use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_DOWNLOAD: usize = 16 * 1024 * 1024;
const USER_AGENT: &str = "MHGU-Relink/0.1 (cloud saves)";
const PROPFIND_BODY: &[u8] = br#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:getlastmodified/><d:getcontentlength/><d:resourcetype/></d:prop></d:propfind>"#;

/// One user operation (test, list, upload, or download). The deadline covers all HTTP
/// requests the operation makes, including the upload read-back.
pub struct Cloud {
    user: String,
    password: String,
    started: Instant,
}

impl Cloud {
    /// Validate credentials and start the operation deadline.
    pub fn new(user: &str, password: &str) -> Result<Self> {
        if user.is_empty() || password.is_empty() {
            return Err(Error::new("请填写坚果云账号和应用密码。"));
        }
        if user.len() > 1024 || password.len() > 4096 {
            return Err(Error::new("坚果云账号或应用密码过长。"));
        }
        if user.contains(':') {
            return Err(Error::new("坚果云账号不能包含冒号。"));
        }
        if user.chars().any(|ch| ch.is_control()) || password.chars().any(|ch| ch.is_control()) {
            return Err(Error::new("坚果云账号或应用密码包含非法字符。"));
        }
        Ok(Self {
            user: user.to_owned(),
            password: password.to_owned(),
            started: Instant::now(),
        })
    }

    fn remaining(&self) -> Result<Duration> {
        let remaining = OVERALL_TIMEOUT
            .checked_sub(self.started.elapsed())
            .filter(|left| *left > Duration::from_millis(20))
            .ok_or_else(|| Error::new("坚果云操作超时。"))?;
        Ok(remaining)
    }

    fn agent(&self) -> Result<ureq::Agent> {
        let remaining = self.remaining()?;
        Ok(ureq::AgentBuilder::new()
            .timeout_connect(remaining.min(CONNECT_TIMEOUT))
            .timeout(remaining)
            .redirects(0)
            .user_agent(USER_AGENT)
            .build())
    }

    fn authorization(&self) -> String {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", self.user, self.password));
        format!("Basic {token}")
    }

    fn propfind(&self, url: &str, depth: u8) -> Result<Vec<u8>> {
        let agent = self.agent()?;
        let authorization = self.authorization();
        let depth = if depth == 0 { "0" } else { "1" };
        let response = agent
            .request("PROPFIND", url)
            .set("Authorization", &authorization)
            .set("Accept-Encoding", "identity")
            .set("Depth", depth)
            .set("Content-Type", "application/xml; charset=utf-8")
            .send_bytes(PROPFIND_BODY)
            .map_err(request_error)?;
        let status = response.status();
        if status != 207 && status != 200 {
            return Err(status_error(status));
        }
        read_capped(response, xml::MAX_XML)
    }

    fn get(&self, url: &str) -> Result<Vec<u8>> {
        let agent = self.agent()?;
        let authorization = self.authorization();
        let response = agent
            .request("GET", url)
            .set("Authorization", &authorization)
            .set("Accept-Encoding", "identity")
            .call()
            .map_err(request_error)?;
        let status = response.status();
        if status != 200 {
            return Err(status_error(status));
        }
        read_capped(response, MAX_DOWNLOAD)
    }

    fn put_new(&self, url: &str, body: &[u8]) -> Result<()> {
        let agent = self.agent()?;
        let authorization = self.authorization();
        let response = agent
            .request("PUT", url)
            .set("Authorization", &authorization)
            .set("Accept-Encoding", "identity")
            .set("Content-Type", "application/zip")
            .set("If-None-Match", "*")
            .send_bytes(body)
            .map_err(request_error)?;
        match response.status() {
            200 | 201 | 204 => Ok(()),
            status => Err(status_error(status)),
        }
    }

    /// Verify credentials and that the server answers a Depth-0 PROPFIND with XML.
    pub fn test(&self) -> Result<()> {
        let url = format!("{DAV_ROOT}/");
        let body = self.propfind(&url, 0)?;
        xml::ensure_multistatus(&body)
    }

    /// List files in the fixed folder, newest first, at most `max` items.
    pub fn list(&self, folder: &str, max: usize) -> Result<Vec<RemoteFile>> {
        let _ = folder_path(folder)?;
        let url = folder_url(folder, true)?;
        let body = self.propfind(&url, 1)?;
        xml::parse_propfind(&body, folder, max)
    }

    /// Upload the current save. MHXX saves are converted with `template` (a 3DS save);
    /// MHGU ignores `template`. A same-named cloud file is never overwritten.
    pub fn upload(
        &self,
        folder: &str,
        save_path: &Path,
        template: Option<&Path>,
        name: &str,
    ) -> Result<()> {
        let _ = folder_path(folder)?;
        validate_name(name)?;
        let gu = save::read_gu(save_path)?;
        let payload = if folder == FOLDER_XX {
            let template = template
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or_else(|| Error::new("MHXX 上传需要 3DS 模板存档路径。"))?;
            let template = save::read_xx(template)?;
            let converted = convert::gu_to_xx(&gu, &template)?;
            save::validate_xx(&converted)?;
            converted
        } else {
            gu
        };
        let archive = zip::pack_system(&payload)?;
        let url = file_url(folder, name)?;
        self.put_new(&url, &archive)?;
        let downloaded = self.get(&url)?;
        if downloaded != archive {
            return Err(Error::new("上传后校验失败：云端内容与本地不一致。"));
        }
        Ok(())
    }

    /// Download `remote_name` into `save_path`. MHXX archives are converted with
    /// `template` (the current MHGU save); MHGU ignores `template`. The target is only
    /// replaced after the download, ZIP, size, marker and conversion all validate.
    pub fn download(
        &self,
        folder: &str,
        remote_name: &str,
        save_path: &Path,
        template: Option<&Path>,
    ) -> Result<()> {
        let _ = folder_path(folder)?;
        validate_name(remote_name)?;
        let template_data = if folder == FOLDER_XX {
            let template = template
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or_else(|| Error::new("MHXX 下载需要当前 MHGU 存档作为模板。"))?;
            Some(save::read_gu(template)?)
        } else {
            None
        };
        let url = file_url(folder, remote_name)?;
        let archive = self.get(&url)?;
        let expected = if folder == FOLDER_XX { save::XX_SIZE } else { save::GU_SIZE };
        let payload = zip::extract_system(&archive, expected)?;
        crate::local::layout(&payload)?;
        let gu = if folder == FOLDER_XX {
            let template = template_data
                .as_deref()
                .ok_or_else(|| Error::new("内部错误：缺少 MHGU 模板存档。"))?;
            let out = convert::xx_to_gu(&payload, template)?;
            save::validate_gu(&out)?;
            out
        } else {
            save::validate_gu(&payload)?;
            payload
        };
        save::write_atomic_gu(save_path, &gu)
    }
}

fn read_capped(response: ureq::Response, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    response
        .into_reader()
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|error| Error::new(format!("读取云端响应失败：{error}")))?;
    if data.len() > limit {
        return Err(Error::new("云端响应过大。"));
    }
    Ok(data)
}

fn request_error(error: ureq::Error) -> Error {
    match error {
        ureq::Error::Status(status, _) => status_error(status),
        ureq::Error::Transport(transport) => {
            let kind = match transport.kind() {
                ureq::ErrorKind::Dns => "域名解析失败",
                ureq::ErrorKind::ConnectionFailed => "连接失败",
                ureq::ErrorKind::Io => "网络读写失败",
                ureq::ErrorKind::TooManyRedirects => "重定向过多",
                ureq::ErrorKind::InsecureRequestHttpsOnly => "连接不安全",
                _ => "网络错误",
            };
            match transport.message() {
                Some(detail) => Error::new(format!("无法连接坚果云（{kind}）：{detail}")),
                None => Error::new(format!("无法连接坚果云（{kind}）。")),
            }
        }
    }
}

fn status_error(status: u16) -> Error {
    match status {
        300..=399 => Error::new("服务器要求重定向，已拒绝连接。"),
        401 | 403 => Error::new("坚果云账号或应用密码不正确，或没有权限。"),
        404 => Error::new("云端目录或文件不存在。"),
        409 | 412 => Error::new("云端已有同名文件或请求冲突，不会覆盖。"),
        413 => Error::new("上传的云存档过大。"),
        429 => Error::new("请求过于频繁，请稍后再试。"),
        507 => Error::new("坚果云空间不足。"),
        500..=599 => Error::new(format!("坚果云服务器暂时不可用（HTTP {status}）。")),
        _ => Error::new(format!("坚果云请求失败（HTTP {status}）。")),
    }
}

fn encode_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn encode_path(path: &str) -> String {
    path.split('/').map(encode_segment).collect::<Vec<_>>().join("/")
}

fn folder_url(folder: &str, trailing_slash: bool) -> Result<String> {
    let path = encode_path(folder_path(folder)?);
    let mut url = format!("{DAV_ROOT}{path}");
    if trailing_slash {
        url.push('/');
    }
    Ok(url)
}

fn file_url(folder: &str, name: &str) -> Result<String> {
    validate_name(name)?;
    let path = encode_path(folder_path(folder)?);
    Ok(format!("{DAV_ROOT}{path}/{}", encode_segment(name)))
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::new("云存档文件名不能为空。"));
    }
    if name.len() > 255 {
        return Err(Error::new("云存档文件名过长。"));
    }
    if name == "." || name == ".." {
        return Err(Error::new("云存档文件名无效。"));
    }
    if name
        .bytes()
        .any(|byte| byte == b'/' || byte == b'\\' || byte < 0x20 || byte == 0x7f)
    {
        return Err(Error::new("云存档文件名不能包含路径分隔符或控制字符。"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_urls_are_percent_encoded_utf8() {
        assert_eq!(
            folder_url("MHGU", true).unwrap(),
            "https://dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHGU/"
        );
        assert_eq!(
            folder_url("MHXX", false).unwrap(),
            "https://dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHXX"
        );
    }

    #[test]
    fn file_urls_encode_the_name_as_one_segment() {
        assert_eq!(
            file_url("MHGU", "PC save 1.zip").unwrap(),
            "https://dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHGU/PC%20save%201.zip"
        );
        assert_eq!(
            file_url("MHXX", "存档.zip").unwrap(),
            "https://dav.jianguoyun.com/dav/MH%E5%AD%98%E6%A1%A3/MHXX/%E5%AD%98%E6%A1%A3.zip"
        );
    }

    #[test]
    fn unsafe_names_are_rejected() {
        for name in ["", ".", "..", "a/b.zip", "a\\b.zip", "a\nb.zip", &"x".repeat(256)] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
        validate_name("PC_MHGU_20261129_120000.zip").unwrap();
    }

    #[test]
    fn credentials_are_validated_before_any_request() {
        assert!(Cloud::new("", "pass").is_err());
        assert!(Cloud::new("mail@example.com", "").is_err());
        assert!(Cloud::new("user:name", "pass").is_err());
        assert!(Cloud::new("user", "line\nbreak").is_err());
        assert!(Cloud::new("mail@example.com", "app-password").is_ok());
    }

    #[test]
    fn statuses_become_clear_chinese_errors() {
        assert!(status_error(401).message().contains("密码"));
        assert!(status_error(404).message().contains("不存在"));
        assert!(status_error(412).message().contains("不会覆盖"));
        assert!(status_error(301).message().contains("重定向"));
        assert!(status_error(503).message().contains("HTTP 503"));
    }

    #[test]
    fn authorization_header_is_basic_and_contains_no_newline() {
        let cloud = Cloud::new("user@example.com", "secret").unwrap();
        let header = cloud.authorization();
        assert!(header.starts_with("Basic "));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&header[6..])
            .unwrap();
        assert_eq!(decoded, b"user@example.com:secret");
    }
}
