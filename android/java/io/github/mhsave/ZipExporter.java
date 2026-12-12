// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors
package io.github.mhsave;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Date;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Builds the cloud ZIP: one root-level entry named {@code system}.
 *
 * <p>The save is validated by the caller before packing; this class never guesses a game format,
 * so it can pack either an MHGU save or an MHXX save that was converted for upload.</p>
 */
public final class ZipExporter {
    private ZipExporter() {}

    /**
     * Packs {@code save} as {@code system} into a ZIP.
     *
     * @param save   the bytes to write (5,159,100 for MHGU, 4,726,152 for MHXX)
     * @param when   timestamp for the entry, or null for the current time
     */
    public static byte[] pack(byte[] save, Date when) throws IOException {
        if (save == null || save.length == 0) throw new IOException("没有可打包的存档（save）。");
        if (save.length > SaveArchive.MAX_ZIP) throw new IOException("存档太大，无法打包（save）。");

        CRC32 crc = new CRC32();
        crc.update(save, 0, save.length);
        ZipEntry entry = new ZipEntry("system");
        entry.setTime(when == null ? System.currentTimeMillis() : when.getTime());
        entry.setSize(save.length);
        entry.setCrc(crc.getValue());

        ByteArrayOutputStream bytes = new ByteArrayOutputStream(save.length / 2);
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            zip.putNextEntry(entry);
            zip.write(save);
            zip.closeEntry();
        }
        return bytes.toByteArray();
    }
}
