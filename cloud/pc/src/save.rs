// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors

//! Save sizes, markers, size-capped reads, and atomic replacement.

use crate::{Error, Result};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A Switch MHGU `system` file.
pub const GU_SIZE: usize = 5_159_100;
/// A 3DS MHXX `system` file.
pub const XX_SIZE: usize = 4_726_152;
/// Offset of the MHGU save marker.
pub const GU_MARK_OFFSET: usize = 0x14;
/// The bytes a valid MHGU save has at [`GU_MARK_OFFSET`].
pub const GU_MARK: [u8; 4] = [0x74, 0xee, 0xb2, 0x36];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Fail unless `data` is exactly one Switch MHGU save with the expected marker.
pub fn validate_gu(data: &[u8]) -> Result<()> {
    if data.len() != GU_SIZE {
        return Err(Error::new(format!(
            "存档大小不正确：MHGU 存档需要 {GU_SIZE} 字节，实际是 {} 字节。",
            data.len()
        )));
    }
    let marker = &data[GU_MARK_OFFSET..GU_MARK_OFFSET + GU_MARK.len()];
    if marker != GU_MARK {
        return Err(Error::new(
            "存档标记不正确：偏移 0x14 处不是 74 ee b2 36，这不是 MHGU 存档。",
        ));
    }
    Ok(())
}

/// Fail unless `data` is exactly one 3DS MHXX save. The 3DS format has no marker.
pub fn validate_xx(data: &[u8]) -> Result<()> {
    if data.len() != XX_SIZE {
        return Err(Error::new(format!(
            "存档大小不正确：MHXX 存档需要 {XX_SIZE} 字节，实际是 {} 字节。",
            data.len()
        )));
    }
    Ok(())
}

fn read_sized(path: &Path, expected: usize, kind: &str) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path)
        .map_err(|error| Error::new(format!("读取{kind}失败：{error}")))?;
    if !metadata.is_file() {
        return Err(Error::new(format!("{kind}不是普通文件。")));
    }
    if metadata.len() != expected as u64 {
        return Err(Error::new(format!(
            "{kind}大小不正确：需要 {expected} 字节，实际是 {} 字节。",
            metadata.len()
        )));
    }
    let file = File::open(path)
        .map_err(|error| Error::new(format!("读取{kind}失败：{error}")))?;
    let mut data = Vec::with_capacity(expected);
    // Cap the read as well: the file could grow between metadata() and open().
    file.take(expected as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|error| Error::new(format!("读取{kind}失败：{error}")))?;
    if data.len() != expected {
        return Err(Error::new(format!(
            "{kind}大小不正确：需要 {expected} 字节，实际是 {} 字节。",
            data.len()
        )));
    }
    Ok(data)
}

/// Read and validate a Switch MHGU save.
pub fn read_gu(path: &Path) -> Result<Vec<u8>> {
    let data = read_sized(path, GU_SIZE, "MHGU 存档")?;
    validate_gu(&data)?;
    Ok(data)
}

/// Read and validate a 3DS MHXX save.
pub fn read_xx(path: &Path) -> Result<Vec<u8>> {
    let data = read_sized(path, XX_SIZE, "MHXX 模板")?;
    validate_xx(&data)?;
    Ok(data)
}

struct TempGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_temp(parent: &Path, target: &std::ffi::OsStr) -> std::io::Result<(File, PathBuf)> {
    for _ in 0..128 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut name = OsString::from(".");
        name.push(target);
        name.push(format!(".tmp-{}-{counter}", std::process::id()));
        let path = parent.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "无法创建唯一的临时文件",
    ))
}

/// Replace `target` atomically with `data`: write a sibling temp file, fsync it, then
/// rename over the target. On any failure the old target is left untouched.
pub fn write_atomic(target: &Path, data: &[u8]) -> Result<()> {
    let file_name = target
        .file_name()
        .ok_or_else(|| Error::new("存档目标路径无效。"))?;
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(Error::new("存档目录不存在。"));
    }

    let (mut file, temp) = create_temp(parent, file_name)
        .map_err(|error| Error::new(format!("创建临时存档失败：{error}")))?;
    let guard = TempGuard { path: temp.clone(), armed: true };
    file.write_all(data)
        .map_err(|error| Error::new(format!("写入临时存档失败：{error}")))?;
    file.sync_all()
        .map_err(|error| Error::new(format!("同步临时存档失败：{error}")))?;
    drop(file);

    replace_file(&temp, target)
        .map_err(|error| Error::new(format!("替换存档失败：{error}")))?;
    let mut guard = guard;
    guard.armed = false;

    // Make the rename durable. Not every filesystem allows fsync on a directory; the
    // file itself was already synced, so a failure here must not claim the write failed.
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Write a validated MHGU save atomically. Validation happens before the temporary file
/// is created, so a bad payload cannot disturb an existing target.
pub fn write_atomic_gu(target: &Path, data: &[u8]) -> Result<()> {
    validate_gu(data)?;
    write_atomic(target, data)
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::rename(from, to)
}

#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }

    let existing: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let new_name: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe {
        MoveFileExW(
            existing.as_ptr(),
            new_name.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "mhgu-cloud-save-{}-{}",
                std::process::id(),
                DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn gu(seed: u8) -> Vec<u8> {
        let mut data: Vec<u8> = (0..GU_SIZE).map(|i| (i as u8).wrapping_add(seed)).collect();
        data[GU_MARK_OFFSET..GU_MARK_OFFSET + 4].copy_from_slice(&GU_MARK);
        data
    }

    fn xx() -> Vec<u8> {
        (0..XX_SIZE).map(|i| (i as u8).wrapping_mul(3)).collect()
    }

    #[test]
    fn gu_requires_an_exact_size_and_marker() {
        let mut data = gu(1);
        validate_gu(&data).unwrap();
        data[GU_MARK_OFFSET] ^= 1;
        let error = validate_gu(&data).unwrap_err();
        assert!(error.message().contains("标记"));
        assert!(validate_gu(&data[..GU_SIZE - 1]).unwrap_err().message().contains("大小"));
    }

    #[test]
    fn xx_requires_an_exact_size() {
        let data = xx();
        validate_xx(&data).unwrap();
        assert!(validate_xx(&data[..XX_SIZE - 1]).is_err());
        assert!(validate_xx(&[0u8; 20]).is_err());
    }

    #[test]
    fn reads_are_size_capped_and_validated() {
        let dir = TestDir::new();
        let gu_path = dir.0.join("gu");
        fs::write(&gu_path, gu(2)).unwrap();
        assert_eq!(read_gu(&gu_path).unwrap().len(), GU_SIZE);

        let short = dir.0.join("short");
        fs::write(&short, vec![0u8; 10]).unwrap();
        assert!(read_gu(&short).unwrap_err().message().contains("大小"));
        assert!(read_gu(&dir.0.join("missing")).is_err());

        let xx_path = dir.0.join("xx");
        fs::write(&xx_path, xx()).unwrap();
        assert_eq!(read_xx(&xx_path).unwrap().len(), XX_SIZE);
        fs::write(&xx_path, vec![0u8; 10]).unwrap();
        assert!(read_xx(&xx_path).unwrap_err().message().contains("大小"));
    }

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp_file() {
        let dir = TestDir::new();
        let target = dir.0.join("system");
        fs::write(&target, b"old").unwrap();
        write_atomic(&target, b"new contents").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new contents");
        let names: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("system")]);
    }

    #[test]
    fn validation_failure_leaves_the_existing_target_untouched() {
        let dir = TestDir::new();
        let target = dir.0.join("system");
        let original = gu(3);
        fs::write(&target, &original).unwrap();
        let mut broken = original.clone();
        broken[GU_MARK_OFFSET] = 0;
        assert!(write_atomic_gu(&target, &broken).is_err());
        assert_eq!(fs::read(&target).unwrap(), original);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn a_directory_target_is_not_damaged() {
        let dir = TestDir::new();
        let target = dir.0.join("system");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), b"keep").unwrap();
        assert!(write_atomic(&target, b"payload").is_err());
        assert!(target.is_dir());
        assert_eq!(fs::read(target.join("keep")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn a_missing_parent_directory_is_a_clear_error() {
        let dir = TestDir::new();
        let target = dir.0.join("missing").join("system");
        let error = write_atomic(&target, b"payload").unwrap_err();
        assert!(error.message().contains("目录"));
    }

    #[test]
    fn atomic_gu_write_accepts_only_a_valid_save() {
        let dir = TestDir::new();
        let target = dir.0.join("system");
        write_atomic_gu(&target, &gu(4)).unwrap();
        assert_eq!(read_gu(&target).unwrap().len(), GU_SIZE);
    }
}
