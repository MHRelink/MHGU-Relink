// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors

//! JianguoYun WebDAV cloud saves for MHGU Relink.
//!
//! This crate implements the small C surface declared in `runtime/cloud.h`: blocking
//! connection tests, folder listing, upload with a read-back check, and download with
//! validation before an atomic replace of the live save. It also owns the MHGU (Switch)
//! and MHXX (3DS) save conversion, ZIP packing/extraction, and the WebDAV XML parser.
//!
//! Everything is written from the public save format description. No password is ever
//! included in an error message or written to a log.

use std::ffi::{c_char, c_int, CStr};
use std::fmt;

mod local;
pub mod convert;
pub mod dav;
pub mod save;
pub mod xml;
pub mod zip;

/// Fixed WebDAV root. The folder argument selects one child collection.
pub const DAV_ROOT: &str = "https://dav.jianguoyun.com/dav";
/// Cloud folder for Switch saves.
pub const FOLDER_GU: &str = "MHGU";
/// Cloud folder for 3DS saves.
pub const FOLDER_XX: &str = "MHXX";

/// An error whose message is suitable for the C UI (Chinese, UTF-8, no credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Validate the folder argument and return its path relative to the WebDAV root.
pub(crate) fn folder_path(folder: &str) -> Result<&'static str> {
    match folder {
        FOLDER_GU => Ok("/MH存档/MHGU"),
        FOLDER_XX => Ok("/MH存档/MHXX"),
        _ => Err(Error::new("云存档文件夹必须是 MHGU 或 MHXX。")),
    }
}

/// The C `CloudItem` from `runtime/cloud.h`: fixed-size UTF-8 fields, then the size.
pub const CLOUD_NAME_MAX: usize = 256;
pub const CLOUD_DATE_MAX: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CloudItem {
    pub name: [u8; CLOUD_NAME_MAX],
    pub modified: [u8; CLOUD_DATE_MAX],
    pub size: i64,
}

impl CloudItem {
    fn empty() -> Self {
        Self {
            name: [0; CLOUD_NAME_MAX],
            modified: [0; CLOUD_DATE_MAX],
            size: 0,
        }
    }

    fn fill(name: &str, modified: &str, size: i64) -> Self {
        let mut item = Self::empty();
        write_cfield(&mut item.name, name);
        write_cfield(&mut item.modified, modified);
        item.size = size;
        item
    }
}

/// Copy a UTF-8 string into a NUL-terminated C field, truncating on a character boundary.
fn write_cfield(field: &mut [u8], text: &str) {
    if field.is_empty() {
        return;
    }
    let limit = field.len() - 1;
    let raw = text.as_bytes();
    let mut len = raw.len().min(limit);
    while len > 0 && !text.is_char_boundary(len) {
        len -= 1;
    }
    field[..len].copy_from_slice(&raw[..len]);
    field[len..].fill(0);
}

unsafe fn read_arg(ptr: *const c_char, what: &str) -> Result<String> {
    if ptr.is_null() {
        return Err(Error::new(format!("缺少{what}。")));
    }
    match CStr::from_ptr(ptr).to_str() {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => Err(Error::new(format!("{what}不是有效的 UTF-8。"))),
    }
}

unsafe fn read_opt_arg(ptr: *const c_char, what: &str) -> Result<Option<String>> {
    if ptr.is_null() {
        Ok(None)
    } else {
        read_arg(ptr, what).map(Some)
    }
}

unsafe fn write_why(why: *mut c_char, why_size: usize, message: &str) {
    if why.is_null() || why_size == 0 {
        return;
    }
    // The header promises a caller-owned buffer of why_size bytes. Cap the length we
    // actually touch so a bogus huge value cannot overflow the pointer arithmetic.
    let cap = why_size.min(1 << 20);
    let buffer = std::slice::from_raw_parts_mut(why as *mut u8, cap);
    let raw = message.as_bytes();
    let mut len = raw.len().min(cap - 1);
    while len > 0 && !message.is_char_boundary(len) {
        len -= 1;
    }
    buffer[..len].copy_from_slice(&raw[..len]);
    buffer[len..].fill(0);
}

/// Run an FFI body, converting both ordinary errors and panics into a Chinese `why`.
unsafe fn ffi_call<T, F>(why: *mut c_char, why_size: usize, body: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            write_why(why, why_size, error.message());
            Err(error)
        }
        Err(_) => {
            write_why(why, why_size, "云存档内部错误。");
            Err(Error::new("云存档内部错误。"))
        }
    }
}

/// 0 on success, -1 on failure. Checks the account, then the WebDAV root with Depth 0.
#[no_mangle]
pub unsafe extern "C" fn cloud_test(
    user: *const c_char,
    password: *const c_char,
    why: *mut c_char,
    why_size: usize,
) -> c_int {
    write_why(why, why_size, "");
    let result = ffi_call(why, why_size, || {
        let user = read_arg(user, "账号")?;
        let password = read_arg(password, "应用密码")?;
        dav::Cloud::new(&user, &password)?.test()
    });
    if result.is_ok() { 0 } else { -1 }
}

/// 0 on success, -1 on failure. `count` receives the number of items written.
#[no_mangle]
pub unsafe extern "C" fn cloud_list(
    user: *const c_char,
    password: *const c_char,
    folder: *const c_char,
    items: *mut CloudItem,
    max: c_int,
    count: *mut c_int,
    why: *mut c_char,
    why_size: usize,
) -> c_int {
    write_why(why, why_size, "");
    let result = ffi_call(why, why_size, || {
        if count.is_null() {
            return Err(Error::new("缺少列表数量输出参数。"));
        }
        *count = 0;
        if max < 0 {
            return Err(Error::new("云端列表容量不能为负数。"));
        }
        let max = max as usize;
        if max > 0 && items.is_null() {
            return Err(Error::new("缺少云端列表缓冲区。"));
        }
        let user = read_arg(user, "账号")?;
        let password = read_arg(password, "应用密码")?;
        let folder = read_arg(folder, "云存档文件夹")?;
        let files = dav::Cloud::new(&user, &password)?.list(&folder, max)?;
        for (index, file) in files.iter().enumerate() {
            *items.add(index) = CloudItem::fill(&file.name, &file.modified, file.size);
        }
        *count = files.len() as c_int;
        Ok(())
    });
    if result.is_ok() { 0 } else { -1 }
}

/// 0 on success, -1 on failure. Never overwrites a same-named cloud file.
#[no_mangle]
pub unsafe extern "C" fn cloud_upload(
    user: *const c_char,
    password: *const c_char,
    folder: *const c_char,
    save_path: *const c_char,
    template_path: *const c_char,
    name: *const c_char,
    why: *mut c_char,
    why_size: usize,
) -> c_int {
    write_why(why, why_size, "");
    let result = ffi_call(why, why_size, || {
        let user = read_arg(user, "账号")?;
        let password = read_arg(password, "应用密码")?;
        let folder = read_arg(folder, "云存档文件夹")?;
        let save_path = read_arg(save_path, "存档路径")?;
        let name = read_arg(name, "云存档文件名")?;
        let template_owned = if folder == FOLDER_XX {
            read_opt_arg(template_path, "模板路径")?
        } else {
            None
        };
        let template = template_owned.as_deref().filter(|path| !path.is_empty());
        dav::Cloud::new(&user, &password)?.upload(
            &folder,
            std::path::Path::new(&save_path),
            template.map(std::path::Path::new),
            &name,
        )
    });
    if result.is_ok() { 0 } else { -1 }
}

/// 0 on success, -1 on failure. The target is replaced atomically after validation.
#[no_mangle]
pub unsafe extern "C" fn cloud_download(
    user: *const c_char,
    password: *const c_char,
    folder: *const c_char,
    remote_name: *const c_char,
    save_path: *const c_char,
    template_path: *const c_char,
    why: *mut c_char,
    why_size: usize,
) -> c_int {
    write_why(why, why_size, "");
    let result = ffi_call(why, why_size, || {
        let user = read_arg(user, "账号")?;
        let password = read_arg(password, "应用密码")?;
        let folder = read_arg(folder, "云存档文件夹")?;
        let remote_name = read_arg(remote_name, "云存档文件名")?;
        let save_path = read_arg(save_path, "存档路径")?;
        let template_owned = if folder == FOLDER_XX {
            read_opt_arg(template_path, "模板路径")?
        } else {
            None
        };
        let template = template_owned.as_deref().filter(|path| !path.is_empty());
        dav::Cloud::new(&user, &password)?.download(
            &folder,
            &remote_name,
            std::path::Path::new(&save_path),
            template.map(std::path::Path::new),
        )
    });
    if result.is_ok() { 0 } else { -1 }
}

/// Convert a 3DS MHXX save with the current MHGU save as template. Used by the PC importer.
#[no_mangle]
pub unsafe extern "C" fn save_convert_xx_to_gu(
    xx_path: *const c_char,
    template_path: *const c_char,
    out_path: *const c_char,
    why: *mut c_char,
    why_size: usize,
) -> c_int {
    write_why(why, why_size, "");
    let result = ffi_call(why, why_size, || {
        let xx_path = read_arg(xx_path, "MHXX 存档路径")?;
        let template_path = read_arg(template_path, "MHGU 模板路径")?;
        let out_path = read_arg(out_path, "输出路径")?;
        let xx = save::read_xx(std::path::Path::new(&xx_path))?;
        let gu = save::read_gu(std::path::Path::new(&template_path))?;
        let converted = convert::xx_to_gu(&xx, &gu)?;
        save::write_atomic_gu(std::path::Path::new(&out_path), &converted)
    });
    if result.is_ok() { 0 } else { -1 }
}

/// Reserved by the header. This crate never returns an allocated string, so there is
/// nothing to release; the call is deliberately a no-op.
#[no_mangle]
pub extern "C" fn cloud_free(_p: *mut c_char) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn cloud_item_matches_the_c_layout() {
        assert_eq!(size_of::<CloudItem>(), 328);
        assert_eq!(offset_of!(CloudItem, name), 0);
        assert_eq!(offset_of!(CloudItem, modified), 256);
        assert_eq!(offset_of!(CloudItem, size), 320);
    }

    #[test]
    fn fields_are_utf8_safe_and_nul_terminated() {
        let item = CloudItem::fill(&"档".repeat(200), "Sat, 29 Nov 2026 10:00:00 GMT", 42);
        let name = unsafe { CStr::from_ptr(item.name.as_ptr() as *const c_char) }.to_str().unwrap();
        assert!(item.name[255] == 0);
        assert_eq!(name, "档".repeat(85));
        let date = unsafe { CStr::from_ptr(item.modified.as_ptr() as *const c_char) }.to_str().unwrap();
        assert_eq!(date, "Sat, 29 Nov 2026 10:00:00 GMT");
        assert_eq!(item.size, 42);
    }

    #[test]
    fn why_truncates_on_a_character_boundary_and_terminates() {
        let mut buffer = [0x55u8; 8];
        unsafe {
            write_why(buffer.as_mut_ptr() as *mut c_char, buffer.len(), "内部错误信息");
        }
        assert_eq!(buffer[7], 0);
        let text = unsafe { CStr::from_ptr(buffer.as_ptr() as *const c_char) }.to_str().unwrap();
        assert_eq!(text, "内部");
    }

    #[test]
    fn why_ignores_an_empty_or_null_buffer() {
        unsafe {
            write_why(std::ptr::null_mut(), 16, "x");
            write_why([0u8; 4].as_mut_ptr() as *mut c_char, 0, "x");
        }
    }

    #[test]
    fn ffi_rejects_a_bad_folder_without_network() {
        let folder = std::ffi::CString::new("NOPE").unwrap();
        let user = std::ffi::CString::new("a").unwrap();
        let pass = std::ffi::CString::new("b").unwrap();
        let mut why = [0i8; 256];
        let mut count = 0;
        let mut items = [CloudItem::empty(); 1];
        let rc = unsafe {
            cloud_list(
                user.as_ptr(),
                pass.as_ptr(),
                folder.as_ptr(),
                items.as_mut_ptr(),
                1,
                &mut count,
                why.as_mut_ptr(),
                why.len(),
            )
        };
        assert_eq!(rc, -1);
        assert_eq!(count, 0);
        let text = unsafe { CStr::from_ptr(why.as_ptr()) }.to_str().unwrap();
        assert!(text.contains("MHGU") && text.contains("MHXX"));
    }

    #[test]
    fn ffi_upload_rejects_a_missing_local_save() {
        let user = std::ffi::CString::new("a").unwrap();
        let pass = std::ffi::CString::new("b").unwrap();
        let folder = std::ffi::CString::new("MHGU").unwrap();
        let save = std::ffi::CString::new("/definitely/not/a/save").unwrap();
        let name = std::ffi::CString::new("PC_MHGU.zip").unwrap();
        let mut why = [0i8; 256];
        let rc = unsafe {
            cloud_upload(
                user.as_ptr(),
                pass.as_ptr(),
                folder.as_ptr(),
                save.as_ptr(),
                std::ptr::null(),
                name.as_ptr(),
                why.as_mut_ptr(),
                why.len(),
            )
        };
        assert_eq!(rc, -1);
        let text = unsafe { CStr::from_ptr(why.as_ptr()) }.to_str().unwrap();
        assert!(text.contains("存档"));
    }

    #[test]
    fn ffi_download_requires_a_template_for_mhxx() {
        let user = std::ffi::CString::new("a").unwrap();
        let pass = std::ffi::CString::new("b").unwrap();
        let folder = std::ffi::CString::new("MHXX").unwrap();
        let remote = std::ffi::CString::new("a.zip").unwrap();
        let save = std::ffi::CString::new("/tmp/nope").unwrap();
        let mut why = [0i8; 256];
        let rc = unsafe {
            cloud_download(
                user.as_ptr(),
                pass.as_ptr(),
                folder.as_ptr(),
                remote.as_ptr(),
                save.as_ptr(),
                std::ptr::null(),
                why.as_mut_ptr(),
                why.len(),
            )
        };
        assert_eq!(rc, -1);
        let text = unsafe { CStr::from_ptr(why.as_ptr()) }.to_str().unwrap();
        assert!(text.contains("模板"));
    }

    #[test]
    fn null_arguments_never_escape_as_a_panic() {
        let mut why = [0i8; 128];
        let rc = unsafe { cloud_test(std::ptr::null(), std::ptr::null(), why.as_mut_ptr(), why.len()) };
        assert_eq!(rc, -1);
        let rc = unsafe { cloud_list(std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null_mut(), 0, std::ptr::null_mut(), why.as_mut_ptr(), why.len()) };
        assert_eq!(rc, -1);
        cloud_free(std::ptr::null_mut());
    }

    #[test]
    fn empty_credentials_are_rejected_before_any_request() {
        let user = std::ffi::CString::new("").unwrap();
        let pass = std::ffi::CString::new("").unwrap();
        let mut why = [0i8; 128];
        let rc = unsafe { cloud_test(user.as_ptr(), pass.as_ptr(), why.as_mut_ptr(), why.len()) };
        assert_eq!(rc, -1);
        let text = unsafe { CStr::from_ptr(why.as_ptr()) }.to_str().unwrap();
        assert!(text.contains("账号"));
    }
}
