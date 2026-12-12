// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors

//! Deterministic MHGU (Switch) <-> MHXX (3DS) save conversion.
//!
//! The shared character blocks are copied verbatim. The only structural difference is
//! the chat-phrase area after each character: MHGU stores 99 records of 104 bytes (60
//! bytes of text followed by 44 unused bytes), while the 3DS save packs the same 60
//! bytes contiguously. The layout below is expressed in absolute file offsets.

use crate::save::{validate_gu, validate_xx, GU_SIZE, XX_SIZE};
use crate::{Error, Result};

/// First byte of slot 0 in an MHGU save.
const GU_HEADER: usize = 1_625_244;
/// First byte of slot 0 in a 3DS MHXX save.
const XX_HEADER: usize = 1_205_364;

const GU_SLOTS: [usize; 3] = [1_625_244, 2_803_037, 3_980_833];
const GU_CHATS: [usize; 3] = [2_792_741, 3_970_537, 5_148_333];
const XX_SLOTS: [usize; 3] = [1_205_364, 2_378_801, 3_552_241];
const XX_CHATS: [usize; 3] = [2_372_861, 3_546_301, 4_719_741];

const CHAT_COUNT: usize = 99;
const XX_CHAT_STEP: usize = 60;
const GU_CHAT_STEP: usize = 104;
const GU_CHAT_PAD: usize = GU_CHAT_STEP - XX_CHAT_STEP;
const TAIL: usize = 471;

fn copy(out: &mut Vec<u8>, src: &[u8], start: usize, len: usize, region: &str) -> Result<()> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| Error::new(format!("内部错误：{region} 偏移溢出。")))?;
    let slice = src
        .get(start..end)
        .ok_or_else(|| Error::new(format!("内部错误：{region} 超出存档范围。")))?;
    out.extend_from_slice(slice);
    Ok(())
}

fn finish(out: Vec<u8>, expected: usize, what: &str) -> Result<Vec<u8>> {
    if out.len() != expected {
        return Err(Error::new(format!(
            "内部错误：{what} 转换后长度是 {}，应为 {expected}。",
            out.len()
        )));
    }
    Ok(out)
}

/// Convert a Switch MHGU save to a 3DS MHXX save. `template` is an MHXX 3DS save whose
/// non-character header is kept.
pub fn gu_to_xx(gu: &[u8], template: &[u8]) -> Result<Vec<u8>> {
    validate_gu(gu)?;
    validate_xx(template)?;

    let mut out = Vec::with_capacity(XX_SIZE);
    // The 3DS template's first word, the source's identity word, then the template
    // through byte 1,205,364 where the first character slot begins.
    copy(&mut out, template, 0, 4, "MHXX 模板头")?;
    copy(&mut out, gu, 40, 4, "MHGU 标识")?;
    copy(&mut out, template, 8, XX_HEADER - 8, "MHXX 模板头")?;

    for index in 0..3 {
        let slot_len = XX_CHATS[index] - XX_SLOTS[index];
        copy(&mut out, gu, GU_SLOTS[index], slot_len, "MHGU 角色槽")?;
        for record in 0..CHAT_COUNT {
            let start = GU_CHATS[index] + record * GU_CHAT_STEP;
            copy(&mut out, gu, start, XX_CHAT_STEP, "MHGU 快捷语")?;
        }
    }
    copy(&mut out, gu, GU_CHATS[2] + CHAT_COUNT * GU_CHAT_STEP, TAIL, "MHGU 结尾")?;
    finish(out, XX_SIZE, "MHGU->MHXX")
}

/// Convert a 3DS MHXX save to a Switch MHGU save. `template` is an MHGU save whose
/// shared header and non-character data are kept; `source`'s 4-byte identity is spliced
/// into it exactly as the format expects.
pub fn xx_to_gu(xx: &[u8], template: &[u8]) -> Result<Vec<u8>> {
    validate_xx(xx)?;
    validate_gu(template)?;

    let mut out = Vec::with_capacity(GU_SIZE);
    copy(&mut out, template, 0, 40, "MHGU 模板头")?;
    copy(&mut out, xx, 4, 4, "MHXX 标识")?;
    // The source's 4-byte identity lands at 40..44; the template's own body header follows.
    copy(&mut out, template, 44, GU_HEADER - 44, "MHGU 模板头")?;

    for index in 0..3 {
        let slot_len = GU_CHATS[index] - GU_SLOTS[index];
        copy(&mut out, xx, XX_SLOTS[index], slot_len, "MHXX 角色槽")?;
        for record in 0..CHAT_COUNT {
            let start = XX_CHATS[index] + record * XX_CHAT_STEP;
            copy(&mut out, xx, start, XX_CHAT_STEP, "MHXX 快捷语")?;
            out.extend_from_slice(&[0u8; GU_CHAT_PAD]);
        }
    }
    copy(&mut out, xx, XX_CHATS[2] + CHAT_COUNT * XX_CHAT_STEP, TAIL, "MHXX 结尾")?;
    finish(out, GU_SIZE, "MHXX->MHGU")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::save::{GU_MARK, GU_MARK_OFFSET};

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed.wrapping_mul(7)))
            .collect()
    }

    fn gu(seed: u8) -> Vec<u8> {
        let mut data = pattern(GU_SIZE, seed);
        data[GU_MARK_OFFSET..GU_MARK_OFFSET + 4].copy_from_slice(&GU_MARK);
        data
    }

    fn xx(seed: u8) -> Vec<u8> {
        pattern(XX_SIZE, seed)
    }

    #[test]
    fn mhxx_round_trip_is_byte_exact() {
        let source = xx(3);
        let template = gu(9);
        let converted = xx_to_gu(&source, &template).unwrap();
        assert_eq!(converted.len(), GU_SIZE);
        let back = gu_to_xx(&converted, &source).unwrap();
        assert_eq!(back, source);
    }

    #[test]
    fn mhgu_to_mhxx_has_the_expected_header_and_length() {
        let source = gu(5);
        let template = xx(11);
        let out = gu_to_xx(&source, &template).unwrap();
        assert_eq!(out.len(), XX_SIZE);
        assert_eq!(&out[0..4], &template[0..4]);
        assert_eq!(&out[4..8], &source[40..44]);
        assert_eq!(&out[8..XX_HEADER], &template[8..XX_HEADER]);
    }

    #[test]
    fn mhxx_to_mhgu_has_the_documented_header_shift() {
        let source = xx(7);
        let template = gu(13);
        let out = xx_to_gu(&source, &template).unwrap();
        assert_eq!(out.len(), GU_SIZE);
        assert_eq!(&out[0..40], &template[0..40]);
        assert_eq!(&out[40..44], &source[4..8]);
        assert_eq!(&out[44..GU_HEADER], &template[44..GU_HEADER]);
    }

    #[test]
    fn chat_records_are_packed_and_padded() {
        let source = xx(17);
        let template = gu(19);
        let out = xx_to_gu(&source, &template).unwrap();
        let first_chat = GU_HEADER + (GU_CHATS[0] - GU_SLOTS[0]);
        assert_eq!(&out[first_chat..first_chat + 60], &source[XX_CHATS[0]..XX_CHATS[0] + 60]);
        assert!(out[first_chat + 60..first_chat + 104].iter().all(|byte| *byte == 0));
        assert_eq!(
            &out[first_chat + 104..first_chat + 164],
            &source[XX_CHATS[0] + 60..XX_CHATS[0] + 120]
        );
    }

    #[test]
    fn mhgu_chat_records_are_read_with_the_104_byte_stride() {
        let source = gu(23);
        let template = xx(29);
        let out = gu_to_xx(&source, &template).unwrap();
        let first_chat = XX_HEADER + (XX_CHATS[0] - XX_SLOTS[0]);
        assert_eq!(&out[first_chat..first_chat + 60], &source[GU_CHATS[0]..GU_CHATS[0] + 60]);
        assert_eq!(
            &out[first_chat + 60..first_chat + 120],
            &source[GU_CHATS[0] + 104..GU_CHATS[0] + 164]
        );
    }

    #[test]
    fn tails_are_copied_verbatim() {
        let source = xx(31);
        let template = gu(37);
        let out = xx_to_gu(&source, &template).unwrap();
        assert_eq!(&out[GU_SIZE - TAIL..], &source[XX_SIZE - TAIL..]);

        let gu_source = gu(41);
        let xx_template = xx(43);
        let out = gu_to_xx(&gu_source, &xx_template).unwrap();
        assert_eq!(&out[XX_SIZE - TAIL..], &gu_source[GU_SIZE - TAIL..]);
    }

    #[test]
    fn conversion_is_deterministic() {
        let source = xx(47);
        let template = gu(53);
        assert_eq!(xx_to_gu(&source, &template).unwrap(), xx_to_gu(&source, &template).unwrap());
        let gu_source = gu(59);
        let xx_template = xx(61);
        assert_eq!(gu_to_xx(&gu_source, &xx_template).unwrap(), gu_to_xx(&gu_source, &xx_template).unwrap());
    }

    #[test]
    fn bad_sizes_and_markers_are_rejected() {
        let source = xx(67);
        let template = gu(71);
        assert!(xx_to_gu(&source[..XX_SIZE - 1], &template).is_err());
        let mut broken = template.clone();
        broken[GU_MARK_OFFSET] = 0;
        assert!(xx_to_gu(&source, &broken).is_err());
        assert!(xx_to_gu(&source, &template[..GU_SIZE - 1]).is_err());

        let gu_source = gu(73);
        let xx_template = xx(79);
        assert!(gu_to_xx(&gu_source[..GU_SIZE - 1], &xx_template).is_err());
        assert!(gu_to_xx(&gu_source, &xx_template[..XX_SIZE - 1]).is_err());
    }

    #[test]
    fn converted_mhgu_output_has_a_valid_marker() {
        let out = xx_to_gu(&xx(83), &gu(89)).unwrap();
        validate_gu(&out).unwrap();
        assert_eq!(&out[GU_MARK_OFFSET..GU_MARK_OFFSET + 4], &GU_MARK);
    }
}
