// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors
package io.github.mhsave;

import java.io.IOException;
import java.util.Arrays;

/**
 * Converts between the Switch (MHGU) and 3DS (MHXX) save layouts.
 *
 * <p>The two games write the same character data but arrange it differently. An MHGU save is
 * {@link #SIZE_MHGU} bytes and an MHXX save is {@link #SIZE_MHXX} bytes. The conversion only moves
 * whole fields around; it never interprets the game data.</p>
 *
 * <p>Layout (offsets in bytes, sets of equal size are copied one after another):</p>
 * <pre>
 * MHGU: header 0 .. 1625244, then three slots (data + a 99 x 104 hunter-card/chum area),
 *       then a 471-byte tail.
 * MHXX: header 0 .. 1205364, then three slots (data + a 99 x 60 area), then a 471-byte tail.
 * </pre>
 *
 * <p>The conversion is deterministic and is tested to round-trip MHXX -> MHGU -> MHXX with a
 * matching MHGU template.</p>
 */
public final class SaveConverter {
    /** Size of a Switch MHGU save. */
    public static final int SIZE_MHGU = 5_159_100;
    /** Size of a 3DS MHXX save. */
    public static final int SIZE_MHXX = 4_726_152;
    /** Offset of the four magic bytes in an MHGU save. */
    public static final int MARK_OFFSET = 0x14;

    private static final byte[] MARK = {0x74, (byte) 0xee, (byte) 0xb2, 0x36};

    /** Header length of an MHGU save; slot 0 starts here. */
    private static final int GU_HEADER = 1_625_244;
    /** Header length of an MHXX save; slot 0 starts here. */
    private static final int XX_HEADER = 1_205_364;

    private static final int[] GU_SLOTS = {1_625_244, 2_803_037, 3_980_833};
    private static final int[] GU_CHATS = {2_792_741, 3_970_537, 5_148_333};
    private static final int[] XX_SLOTS = {1_205_364, 2_378_801, 3_552_241};
    private static final int[] XX_CHATS = {2_372_861, 3_546_301, 4_719_741};

    private static final int CHAT_COUNT = 99;
    /** One MHXX hunter-card/chum record. */
    private static final int XX_CHAT_STEP = 60;
    /** One MHGU hunter-card/chum record: 60 bytes of data followed by 44 unused bytes. */
    private static final int GU_CHAT_STEP = 104;
    private static final int GU_CHAT_PAD = GU_CHAT_STEP - XX_CHAT_STEP;
    private static final int TAIL = 471;

    private SaveConverter() {}

    /** Throws a clear error unless {@code data} is exactly one valid MHGU save. */
    public static void requireMhgu(byte[] data) throws IOException {
        requireSize(data, SIZE_MHGU, "MHGU 存档");
        if (!Arrays.equals(Arrays.copyOfRange(data, MARK_OFFSET, MARK_OFFSET + MARK.length), MARK)) {
            throw new IOException("存档标记不正确（marker）：偏移 0x14 处不是 74 ee b2 36，这不是 MHGU 存档。");
        }
    }

    /** Throws a clear error unless {@code data} is exactly one MHXX save (size check only). */
    public static void requireMhxx(byte[] data) throws IOException {
        requireSize(data, SIZE_MHXX, "MHXX 存档");
    }

    private static void requireSize(byte[] data, int size, String what) throws IOException {
        if (data == null || data.length != size) {
            throw new IOException("存档大小不正确（bytes）：" + what + " 需要 " + size
                    + " 字节，实际是 " + (data == null ? 0 : data.length) + " 字节。");
        }
    }

    /**
     * MHXX (3DS) to MHGU (Switch).
     *
     * @param xx         a 4,726,152-byte MHXX save
     * @param guTemplate a 5,159,100-byte MHGU save whose header is kept
     * @return a new 5,159,100-byte MHGU save
     */
    public static byte[] toSwitch(byte[] xx, byte[] guTemplate) throws IOException {
        requireMhxx(xx);
        requireMhgu(guTemplate);

        byte[] out = new byte[SIZE_MHGU];
        // Header: the template's first 40 bytes, the source's 4-byte identity at 40..44, then
        // the rest of the template header from byte 44 (the GU body's own header).
        System.arraycopy(guTemplate, 0, out, 0, 40);
        System.arraycopy(xx, 4, out, 40, 4);
        System.arraycopy(guTemplate, 44, out, 44, GU_HEADER - 44);

        int at = GU_HEADER;
        for (int i = 0; i < 3; i++) {
            int slotLength = GU_CHATS[i] - GU_SLOTS[i];
            System.arraycopy(xx, XX_SLOTS[i], out, at, slotLength);
            at += slotLength;
            for (int j = 0; j < CHAT_COUNT; j++) {
                System.arraycopy(xx, XX_CHATS[i] + j * XX_CHAT_STEP, out, at, XX_CHAT_STEP);
                at += XX_CHAT_STEP;
                // Each MHXX record sits in a 104-byte MHGU record; the 44 extra bytes stay zero.
                at += GU_CHAT_PAD;
            }
        }
        System.arraycopy(xx, XX_CHATS[2] + CHAT_COUNT * XX_CHAT_STEP, out, at, TAIL);
        at += TAIL;

        if (at != SIZE_MHGU) throw new IOException("内部错误：MHXX 转换长度是 " + at + "，应为 " + SIZE_MHGU);
        return out;
    }

    /**
     * MHGU (Switch) to MHXX (3DS).
     *
     * @param gu         a 5,159,100-byte MHGU save
     * @param xxTemplate a 4,726,152-byte MHXX save whose header is kept
     * @return a new 4,726,152-byte MHXX save
     */
    public static byte[] to3ds(byte[] gu, byte[] xxTemplate) throws IOException {
        requireMhgu(gu);
        requireMhxx(xxTemplate);

        byte[] out = new byte[SIZE_MHXX];
        // Header: the template's magic, the source's identity word, then the template header.
        System.arraycopy(xxTemplate, 0, out, 0, 4);
        System.arraycopy(gu, 40, out, 4, 4);
        System.arraycopy(xxTemplate, 8, out, 8, XX_HEADER - 8);

        int at = XX_HEADER;
        for (int i = 0; i < 3; i++) {
            int slotLength = XX_CHATS[i] - XX_SLOTS[i];
            System.arraycopy(gu, GU_SLOTS[i], out, at, slotLength);
            at += slotLength;
            for (int j = 0; j < CHAT_COUNT; j++) {
                System.arraycopy(gu, GU_CHATS[i] + j * GU_CHAT_STEP, out, at, XX_CHAT_STEP);
                at += XX_CHAT_STEP;
            }
        }
        System.arraycopy(gu, GU_CHATS[2] + CHAT_COUNT * GU_CHAT_STEP, out, at, TAIL);
        at += TAIL;

        if (at != SIZE_MHXX) throw new IOException("内部错误：MHGU 转换长度是 " + at + "，应为 " + SIZE_MHXX);
        return out;
    }
}
