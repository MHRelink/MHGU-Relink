// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors

//! A small, strict ZIP writer/reader for the single `system` save entry.
//!
//! Writing always produces one root-level `system` file. Reading accepts exactly one
//! `system` (at the root, or under one Switch-style title directory) and validates the
//! path of every entry, the local/central headers, the declared size, and the CRC.

use crate::{Error, Result};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::io::{Read, Write};

/// Largest archive accepted from the cloud (the ZIP body is capped before this too).
pub const MAX_ARCHIVE: usize = 16 * 1024 * 1024;
/// Largest uncompressed entry accepted.
pub const MAX_ENTRY: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_NAME: usize = 512;

const LOCAL_SIG: u32 = 0x0403_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const LOCAL_HEADER: usize = 30;
const CENTRAL_HEADER: usize = 46;
const EOCD_LEN: usize = 22;

struct Entry<'a> {
    name: &'a [u8],
    data: &'a [u8],
    method: u16,
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn as_u32(value: usize, what: &str) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::new(format!("{what}过大，无法写入 ZIP。")))
}

fn build(entries: &[Entry<'_>]) -> Result<Vec<u8>> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(Error::new("内部错误：ZIP 条目数量无效。"));
    }
    let mut out = Vec::new();
    let mut central = Vec::new();

    for entry in entries {
        if entry.name.is_empty() || entry.name.len() > u16::MAX as usize {
            return Err(Error::new("内部错误：ZIP 条目名称无效。"));
        }
        if entry.method != 0 && entry.method != 8 {
            return Err(Error::new("内部错误：不支持的 ZIP 压缩方式。"));
        }
        if entry.data.len() as u64 > MAX_ENTRY {
            return Err(Error::new("内部错误：ZIP 条目过大。"));
        }
        let local_offset = as_u32(out.len(), "ZIP 偏移")?;
        let crc = crc32fast::hash(entry.data);
        let declared = as_u32(entry.data.len(), "ZIP 条目")?;

        out.extend_from_slice(&LOCAL_SIG.to_le_bytes());
        push_u16(&mut out, 20); // version needed
        push_u16(&mut out, 0); // flags: not encrypted, no data descriptor
        push_u16(&mut out, entry.method);
        push_u16(&mut out, 0); // DOS time
        push_u16(&mut out, 0x21); // DOS date: 1980-01-01
        push_u32(&mut out, 0); // CRC placeholder, patched below
        push_u32(&mut out, 0); // compressed size placeholder
        push_u32(&mut out, declared);
        push_u16(&mut out, entry.name.len() as u16);
        push_u16(&mut out, 0); // extra length
        out.extend_from_slice(entry.name);

        let data_start = out.len();
        if entry.method == 0 {
            out.extend_from_slice(entry.data);
        } else {
            let mut encoder = DeflateEncoder::new(&mut out, Compression::default());
            encoder
                .write_all(entry.data)
                .map_err(|error| Error::new(format!("压缩存档失败：{error}")))?;
            encoder
                .finish()
                .map_err(|error| Error::new(format!("压缩存档失败：{error}")))?;
        }
        let compressed = out.len() - data_start;
        let compressed = as_u32(compressed, "ZIP 压缩数据")?;
        out[data_start - entry.name.len() - 16..data_start - entry.name.len() - 12]
            .copy_from_slice(&crc.to_le_bytes());
        out[data_start - entry.name.len() - 12..data_start - entry.name.len() - 8]
            .copy_from_slice(&compressed.to_le_bytes());

        central.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
        push_u16(&mut central, 20); // version made by: 2.0
        push_u16(&mut central, 20); // version needed
        push_u16(&mut central, 0); // flags
        push_u16(&mut central, entry.method);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0x21);
        push_u32(&mut central, crc);
        push_u32(&mut central, compressed);
        push_u32(&mut central, declared);
        push_u16(&mut central, entry.name.len() as u16);
        push_u16(&mut central, 0); // extra
        push_u16(&mut central, 0); // comment
        push_u16(&mut central, 0); // disk start
        push_u16(&mut central, 0); // internal attributes
        push_u32(&mut central, 0); // external attributes
        push_u32(&mut central, local_offset);
        central.extend_from_slice(entry.name);
    }

    let central_offset = as_u32(out.len(), "ZIP 中央目录偏移")?;
    let central_size = as_u32(central.len(), "ZIP 中央目录")?;
    out.extend_from_slice(&central);
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    push_u16(&mut out, 0); // disk
    push_u16(&mut out, 0); // central directory disk
    push_u16(&mut out, entries.len() as u16);
    push_u16(&mut out, entries.len() as u16);
    push_u32(&mut out, central_size);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0); // comment length
    if out.len() > MAX_ARCHIVE {
        return Err(Error::new("存档压缩包过大。"));
    }
    Ok(out)
}

/// Pack one root-level `system` entry with DEFLATE.
pub fn pack_system(data: &[u8]) -> Result<Vec<u8>> {
    build(&[Entry { name: b"system", data, method: 8 }])
}

fn safe_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }
    if name[0] == b'/' || name[0] == b'\\' {
        return false;
    }
    if name.len() >= 2 && name[1] == b':' {
        return false;
    }
    if name.iter().any(|byte| *byte == b'\\' || *byte == 0 || *byte < 0x20 || *byte == 0x7f) {
        return false;
    }
    if std::str::from_utf8(name).is_err() {
        return false;
    }
    let trimmed = name.strip_suffix(b"/").unwrap_or(name);
    if trimmed.is_empty() {
        return false;
    }
    !trimmed
        .split(|byte| *byte == b'/')
        .any(|component| component.is_empty() || component == b"." || component == b"..")
}

fn is_system_path(name: &[u8]) -> bool {
    if name.ends_with(b"/") {
        return false;
    }
    let mut components = name.split(|byte| *byte == b'/');
    match (components.next(), components.next(), components.next()) {
        (Some(only), None, _) => only == b"system",
        (Some(_folder), Some(leaf), None) => leaf == b"system",
        _ => false,
    }
}

fn find_eocd(archive: &[u8]) -> Result<usize> {
    if archive.len() < EOCD_LEN {
        return Err(Error::new("ZIP 文件不完整。"));
    }
    let lowest = archive.len().saturating_sub(EOCD_LEN + u16::MAX as usize);
    for offset in (lowest..=archive.len() - EOCD_LEN).rev() {
        if u32_at(archive, offset) != Some(EOCD_SIG) {
            continue;
        }
        let comment = u16_at(archive, offset + 20).unwrap_or(0) as usize;
        if offset.checked_add(EOCD_LEN + comment) == Some(archive.len()) {
            return Ok(offset);
        }
    }
    Err(Error::new("ZIP 文件结尾错误。"))
}

struct Candidate {
    name: Vec<u8>,
    method: u16,
    crc: u32,
    compressed: u32,
    uncompressed: u32,
    local_offset: u32,
}

/// Extract the single `system` save from `archive`, requiring its declared size to be
/// exactly `expected`, and verifying the CRC.
pub fn extract_system(archive: &[u8], expected: usize) -> Result<Vec<u8>> {
    if archive.len() > MAX_ARCHIVE {
        return Err(Error::new("云存档压缩包过大。"));
    }
    if expected as u64 > MAX_ENTRY {
        return Err(Error::new("云存档大小超出限制。"));
    }
    let eocd = find_eocd(archive)?;
    if u16_at(archive, eocd + 4) != Some(0)
        || u16_at(archive, eocd + 6) != Some(0)
        || u16_at(archive, eocd + 8) != u16_at(archive, eocd + 10)
    {
        return Err(Error::new("不支持分卷 ZIP。"));
    }
    let count = u16_at(archive, eocd + 10).unwrap_or(0) as usize;
    if count == 0 {
        return Err(Error::new("ZIP 中没有 system 存档。"));
    }
    if count > MAX_ENTRIES || count == u16::MAX as usize {
        return Err(Error::new("ZIP 条目过多或使用了 ZIP64。"));
    }
    let central_size = u32_at(archive, eocd + 12).unwrap_or(0) as usize;
    let central_offset = u32_at(archive, eocd + 16).unwrap_or(0) as usize;
    if central_size == u32::MAX as usize || central_offset == u32::MAX as usize {
        return Err(Error::new("不支持 ZIP64。"));
    }
    let central_end = central_offset
        .checked_add(central_size)
        .filter(|end| *end <= eocd)
        .ok_or_else(|| Error::new("ZIP 中央目录越界。"))?;

    let mut candidate: Option<Candidate> = None;
    let mut position = central_offset;
    for _ in 0..count {
        if position.checked_add(CENTRAL_HEADER).map_or(true, |end| end > central_end)
            || u32_at(archive, position) != Some(CENTRAL_SIG)
        {
            return Err(Error::new("ZIP 中央目录损坏。"));
        }
        let flags = u16_at(archive, position + 8).unwrap();
        let method = u16_at(archive, position + 10).unwrap();
        let crc = u32_at(archive, position + 16).unwrap();
        let compressed = u32_at(archive, position + 20).unwrap();
        let uncompressed = u32_at(archive, position + 24).unwrap();
        let name_len = u16_at(archive, position + 28).unwrap() as usize;
        let extra_len = u16_at(archive, position + 30).unwrap() as usize;
        let comment_len = u16_at(archive, position + 32).unwrap() as usize;
        let disk = u16_at(archive, position + 34).unwrap();
        let local_offset = u32_at(archive, position + 42).unwrap();

        let name_start = position + CENTRAL_HEADER;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|end| *end <= central_end)
            .ok_or_else(|| Error::new("ZIP 条目名称越界。"))?;
        let next = name_end
            .checked_add(extra_len)
            .and_then(|value| value.checked_add(comment_len))
            .filter(|end| *end <= central_end)
            .ok_or_else(|| Error::new("ZIP 条目越界。"))?;
        let name = &archive[name_start..name_end];
        if !safe_name(name) {
            return Err(Error::new("ZIP 包含不安全的文件路径。"));
        }
        if disk != 0 {
            return Err(Error::new("不支持分卷 ZIP。"));
        }
        if flags & 1 != 0 {
            return Err(Error::new("ZIP 包含加密条目。"));
        }
        if is_system_path(name) {
            if method != 0 && method != 8 {
                return Err(Error::new("system 使用了不支持的 ZIP 压缩方式。"));
            }
            if uncompressed as u64 > MAX_ENTRY {
                return Err(Error::new("system 解压后过大。"));
            }
            if candidate.is_some() {
                return Err(Error::new("ZIP 中包含多个 system 存档。"));
            }
            candidate = Some(Candidate {
                name: name.to_vec(),
                method,
                crc,
                compressed,
                uncompressed,
                local_offset,
            });
        }
        position = next;
    }
    if position != central_end {
        return Err(Error::new("ZIP 中央目录有多余数据。"));
    }

    let candidate = candidate.ok_or_else(|| Error::new("ZIP 中没有 system 存档。"))?;
    if candidate.uncompressed as usize != expected {
        return Err(Error::new(format!(
            "system 大小不正确：需要 {expected} 字节，实际是 {} 字节。",
            candidate.uncompressed
        )));
    }
    if candidate.compressed as usize > archive.len() {
        return Err(Error::new("ZIP 压缩数据越界。"));
    }

    let local = candidate.local_offset as usize;
    if local
        .checked_add(LOCAL_HEADER)
        .map_or(true, |end| end > archive.len() || end > central_offset)
        || u32_at(archive, local) != Some(LOCAL_SIG)
    {
        return Err(Error::new("ZIP 本地文件头损坏。"));
    }
    let local_flags = u16_at(archive, local + 6).unwrap();
    let local_method = u16_at(archive, local + 8).unwrap();
    if local_method != candidate.method || local_flags & 1 != 0 {
        return Err(Error::new("ZIP 本地文件头与中央目录不一致。"));
    }
    if local_flags & 8 == 0 {
        let local_crc = u32_at(archive, local + 14).unwrap();
        let local_compressed = u32_at(archive, local + 18).unwrap();
        let local_uncompressed = u32_at(archive, local + 22).unwrap();
        if local_crc != candidate.crc
            || local_compressed != candidate.compressed
            || local_uncompressed != candidate.uncompressed
        {
            return Err(Error::new("ZIP 本地文件头与中央目录不一致。"));
        }
    }
    let name_len = u16_at(archive, local + 26).unwrap() as usize;
    let extra_len = u16_at(archive, local + 28).unwrap() as usize;
    let name_start = local + LOCAL_HEADER;
    let name_end = name_start
        .checked_add(name_len)
        .filter(|end| *end <= archive.len())
        .ok_or_else(|| Error::new("ZIP 本地文件头名称越界。"))?;
    if archive.get(name_start..name_end) != Some(candidate.name.as_slice()) {
        return Err(Error::new("ZIP 本地文件头名称不一致。"));
    }
    let data_start = name_end
        .checked_add(extra_len)
        .filter(|start| *start <= archive.len())
        .ok_or_else(|| Error::new("ZIP 本地文件头越界。"))?;
    let data_end = data_start
        .checked_add(candidate.compressed as usize)
        .filter(|end| *end <= archive.len() && *end <= central_offset)
        .ok_or_else(|| Error::new("ZIP 压缩数据越界。"))?;
    let compressed = &archive[data_start..data_end];

    let mut output = Vec::with_capacity(expected);
    match candidate.method {
        0 => {
            if candidate.compressed as usize != expected {
                return Err(Error::new("system 压缩大小与声明不一致。"));
            }
            output.extend_from_slice(compressed);
        }
        8 => {
            let decoder = DeflateDecoder::new(compressed);
            decoder
                .take(expected as u64 + 1)
                .read_to_end(&mut output)
                .map_err(|error| Error::new(format!("解压 system 失败：{error}")))?;
        }
        _ => return Err(Error::new("system 使用了不支持的 ZIP 压缩方式。")),
    }
    if output.len() != expected {
        return Err(Error::new(format!(
            "system 解压后大小不正确：需要 {expected} 字节，实际是 {} 字节。",
            output.len()
        )));
    }
    if crc32fast::hash(&output) != candidate.crc {
        return Err(Error::new("system CRC 校验失败，文件已损坏。"));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index as u8).wrapping_mul(17).wrapping_add(5)).collect()
    }

    fn one(name: &[u8], payload: &[u8], method: u16) -> Vec<u8> {
        build(&[Entry { name, data: payload, method }]).unwrap()
    }

    #[test]
    fn pack_and_extract_round_trip() {
        let payload = data(100_000);
        let archive = pack_system(&payload).unwrap();
        assert_eq!(&archive[30..36], b"system");
        assert_eq!(extract_system(&archive, payload.len()).unwrap(), payload);
    }

    #[test]
    fn stored_entries_are_supported() {
        let payload = data(1234);
        let archive = one(b"system", &payload, 0);
        assert_eq!(extract_system(&archive, payload.len()).unwrap(), payload);
    }

    #[test]
    fn a_switch_style_title_folder_is_accepted() {
        let payload = data(2048);
        let archive = build(&[
            Entry { name: b"0100770008DD8000/", data: b"", method: 0 },
            Entry { name: b"0100770008DD8000/system", data: &payload, method: 8 },
            Entry { name: b"0100770008DD8000/system_backup", data: b"old", method: 8 },
        ])
        .unwrap();
        assert_eq!(extract_system(&archive, payload.len()).unwrap(), payload);
    }

    #[test]
    fn a_backup_entry_is_ignored() {
        let payload = data(1024);
        let archive = build(&[
            Entry { name: b"system", data: &payload, method: 8 },
            Entry { name: b"system_backup", data: b"old", method: 8 },
        ])
        .unwrap();
        assert_eq!(extract_system(&archive, payload.len()).unwrap(), payload);
    }

    #[test]
    fn duplicate_system_entries_are_rejected() {
        let payload = data(64);
        let archive = build(&[
            Entry { name: b"system", data: &payload, method: 8 },
            Entry { name: b"system", data: &payload, method: 8 },
        ])
        .unwrap();
        let error = extract_system(&archive, payload.len()).unwrap_err();
        assert!(error.message().contains("多个"));
    }

    #[test]
    fn unsafe_entry_paths_are_rejected() {
        let names: &[&[u8]] = &[
            b"../system",
            b"/system",
            b"system/../system",
            b"folder/../system",
            b"C:system",
            b"system\\evil",
            b"a//system",
            b"./system",
        ];
        for name in names {
            let archive = one(name, b"x", 0);
            let error = extract_system(&archive, 1).unwrap_err();
            assert!(
                error.message().contains("路径") || error.message().contains("system"),
                "{}: {}",
                String::from_utf8_lossy(name),
                error.message()
            );
        }
    }

    #[test]
    fn a_truncated_archive_is_rejected() {
        let archive = pack_system(&data(100)).unwrap();
        assert!(extract_system(&archive[..archive.len() - 5], 100).is_err());
        assert!(extract_system(&[], 0).is_err());
    }

    #[test]
    fn a_crc_mismatch_is_rejected() {
        let payload = data(4096);
        let mut archive = pack_system(&payload).unwrap();
        let eocd = archive.len() - EOCD_LEN;
        let central = u32_at(&archive, eocd + 16).unwrap() as usize;
        archive[14..18].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        archive[central + 16..central + 20].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let error = extract_system(&archive, payload.len()).unwrap_err();
        assert!(error.message().contains("CRC"), "{}", error.message());
    }

    #[test]
    fn a_wrong_declared_size_is_rejected() {
        let payload = data(4096);
        let archive = pack_system(&payload).unwrap();
        let error = extract_system(&archive, payload.len() - 1).unwrap_err();
        assert!(error.message().contains("大小"), "{}", error.message());
    }

    #[test]
    fn encrypted_entries_are_rejected() {
        let payload = data(64);
        let mut archive = pack_system(&payload).unwrap();
        let eocd = archive.len() - EOCD_LEN;
        let central = u32_at(&archive, eocd + 16).unwrap() as usize;
        let flags = u16_at(&archive, central + 8).unwrap() | 1;
        archive[central + 8..central + 10].copy_from_slice(&flags.to_le_bytes());
        assert!(extract_system(&archive, payload.len()).unwrap_err().message().contains("加密"));
    }

    #[test]
    fn zip64_markers_are_rejected() {
        let payload = data(64);
        let mut archive = pack_system(&payload).unwrap();
        let eocd = archive.len() - EOCD_LEN;
        archive[eocd + 10..eocd + 12].copy_from_slice(&u16::MAX.to_le_bytes());
        archive[eocd + 8..eocd + 10].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(extract_system(&archive, payload.len()).is_err());
    }

    #[test]
    fn an_oversized_declaration_is_rejected_before_decompression() {
        let payload = data(64);
        let mut archive = pack_system(&payload).unwrap();
        let eocd = archive.len() - EOCD_LEN;
        let central = u32_at(&archive, eocd + 16).unwrap() as usize;
        let huge = (MAX_ENTRY + 1) as u32;
        archive[central + 24..central + 28].copy_from_slice(&huge.to_le_bytes());
        archive[22..26].copy_from_slice(&huge.to_le_bytes());
        let error = extract_system(&archive, payload.len()).unwrap_err();
        assert!(error.message().contains("过大"), "{}", error.message());
    }

    #[test]
    fn an_archive_larger_than_the_cap_is_rejected() {
        let archive = vec![0u8; MAX_ARCHIVE + 1];
        assert!(extract_system(&archive, 0).unwrap_err().message().contains("过大"));
    }

    #[test]
    fn a_data_descriptor_is_accepted_when_the_central_directory_has_the_truth() {
        let payload = data(2048);
        let mut archive = pack_system(&payload).unwrap();
        // Local flags with bit 3 set; local CRC/sizes are allowed to be zero.
        archive[6..8].copy_from_slice(&8u16.to_le_bytes());
        archive[14..26].fill(0);
        assert_eq!(extract_system(&archive, payload.len()).unwrap(), payload);
    }
}
