// SPDX-License-Identifier: MIT
// Copyright (c) 2026 NovemLaurant
//! Local snapshots for the Relink menu. Downloads never target the live file.
use super::*;
use std::io::Read;
use std::path::Path;

fn ready(path: &Path) -> Result<Vec<u8>> {
    for name in ["system", "system_backup"] {
        for ext in ["mhgu-tmp", "mhgu-commit"] {
            if path.with_file_name(format!("{name}.{ext}")).try_exists().unwrap_or(true) {
                return Err(Error::new("游戏正在写入存档，请稍后再试。"));
            }
        }
    }
    let data = save::read_gu(path)?;
    layout(&data)?;
    Ok(data)
}

pub(crate) fn layout(bytes: &[u8]) -> Result<()> {
    let (start, offsets) = match bytes.len() {
        save::GU_SIZE => (36, [0xb281u32, 0x18cc78, 0x2ac53c, 0x3cbe00]),
        save::XX_SIZE => (0, [0xb280u32, 0x126474, 0x244c34, 0x3633f4]),
        _ => return Err(Error::new("存档长度不正确。")),
    };
    let b = &bytes[start..];
    if b[..4] != 198u32.to_le_bytes() || b[8..12] != 28u32.to_le_bytes()
        || b[4..7].iter().any(|flag| *flag > 1)
        || offsets.iter().enumerate().any(|(i, v)| b[12 + 4*i..16 + 4*i] != v.to_le_bytes()) {
        return Err(Error::new("存档版本、角色槽或分区表无效，已取消操作。"));
    }
    Ok(())
}

fn snapshot(path: &Path, data: &[u8]) -> Result<()> {
    if path.try_exists().unwrap_or(true) {
        return Err(Error::new("备份文件已存在或不可访问。"));
    }
    let archive = zip::pack_system(data)?;
    save::write_atomic(path, &archive)?;
    if unpack(path, data.len())? != data {
        return Err(Error::new("备份回读不一致。"));
    }
    Ok(())
}

fn unpack(path: &Path, size: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(zip::MAX_ARCHIVE as u64 + 1).read_to_end(&mut buf))
        .map_err(|e| Error::new(format!("读取本地 ZIP 失败：{e}")))?;
    let data = zip::extract_system(&buf, size)?;
    layout(&data)?;
    Ok(data)
}

fn restore(live: &Path, archive: &Path, backup: Option<&Path>) -> Result<()> {
    let before = ready(live)?;
    let incoming = match unpack(archive, save::GU_SIZE) {
        Ok(gu) => gu,
        Err(gu_error) => match unpack(archive, save::XX_SIZE) {
            Ok(xx) => convert::xx_to_gu(&xx, &before)?,
            Err(_) => return Err(gu_error),
        },
    };
    save::validate_gu(&incoming)?;
    if let Some(file) = backup { snapshot(file, &before)?; }
    if ready(live)? != before {
        return Err(Error::new("游戏存档已改变，请重新选择。"));
    }
    save::write_atomic_gu(live, &incoming)?;
    if save::read_gu(live)? != incoming {
        return Err(Error::new("覆盖后回读不一致，请检查本地备份。"));
    }
    Ok(())
}

/// # Safety
/// UTF-8 C strings must be readable; backup may be null. why must hold capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn cloud_snapshot(
    apply: c_int, system: *const c_char, archive: *const c_char, backup: *const c_char,
    why: *mut c_char, capacity: usize,
) -> c_int {
    write_why(why, capacity, "");
    let result = ffi_call(why, capacity, || {
        let system = read_arg(system, "存档")?;
        let archive = read_arg(archive, "压缩包")?;
        let backup = read_opt_arg(backup, "备份")?;
        let path = Path::new(&system);
        match apply {
            0 => snapshot(Path::new(&archive), &ready(path)?),
            1 => restore(path, Path::new(&archive), backup.as_deref().map(Path::new)),
            _ => Err(Error::new("未知的本地操作。")),
        }
    });
    if result.is_ok() { 0 } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verified_restore_and_busy_guard() {
        let dir = std::env::temp_dir().join(format!("relink-local-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let live = dir.join("system");
        let incoming = dir.join("download.zip");
        let old = dir.join("backup.zip");
        let mut data = vec![0; save::GU_SIZE];
        data[20..24].copy_from_slice(&save::GU_MARK);
        for (i, v) in [198u32, 1, 28, 0xb281, 0x18cc78, 0x2ac53c, 0x3cbe00].iter().enumerate() {
            data[36+i*4..40+i*4].copy_from_slice(&v.to_le_bytes());
        }
        save::write_atomic_gu(&live, &data).unwrap();
        let mut new = data.clone();
        new[0x18cc9c] = 42;
        snapshot(&incoming, &new).unwrap();
        let pending = live.with_extension("mhgu-commit");
        std::fs::write(&pending, b"busy").unwrap();
        assert!(restore(&live, &incoming, None).is_err());
        assert_eq!(save::read_gu(&live).unwrap(), data);
        std::fs::remove_file(pending).unwrap();
        restore(&live, &incoming, Some(&old)).unwrap();
        assert_eq!(unpack(&old, save::GU_SIZE).unwrap(), data);
        assert_eq!(save::read_gu(&live).unwrap(), new);
        std::fs::write(&incoming, b"invalid").unwrap();
        assert!(restore(&live, &incoming, None).is_err());
        assert_eq!(save::read_gu(&live).unwrap(), new);
        for file in [live, old, incoming] { std::fs::remove_file(file).unwrap(); }
        std::fs::remove_dir(dir).unwrap();
    }
}
