// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors
package io.github.mhsave;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipInputStream;

/**
 * Reads the ZIP files used by the cloud menu.
 *
 * <p>Exactly one {@code system} file is accepted, either at the root or inside the Switch title
 * folder {@code 0100770008DD8000/}. A {@code system_backup} entry is allowed and ignored. The
 * archive is capped (16 MiB compressed, 128 entries, 32 MiB expanded), every path is checked and
 * the extracted save is validated before it is returned.</p>
 */
public final class SaveArchive {
    /** Largest ZIP the cloud client accepts. */
    public static final int MAX_ZIP = 16 * 1024 * 1024;
    /** Largest expanded content across every entry. */
    public static final int MAX_EXPANDED = 32 * 1024 * 1024;
    /** Largest number of ZIP entries. */
    public static final int MAX_ENTRIES = 128;

    private static final String TITLE = "0100770008DD8000";

    private SaveArchive() {}

    /**
     * Extracts and validates the MHGU save from {@code zip}.
     *
     * @throws IOException when the archive is malformed, unsafe, has no/too many system files,
     *                     or the save itself is not a valid MHGU save
     */
    public static byte[] extract(byte[] zip) throws IOException {
        byte[] data = extractEntry(zip);
        SaveConverter.requireMhgu(data);
        return data;
    }

    /**
     * Extracts the system file without assuming which game wrote it. Used for MHXX downloads,
     * whose result is converted to an MHGU save before {@link SaveConverter#requireMhgu} runs.
     */
    public static byte[] extractRaw(byte[] zip) throws IOException {
        return extractEntry(zip);
    }

    private static byte[] extractEntry(byte[] zip) throws IOException {
        if (zip == null || zip.length == 0) throw new IOException("压缩包是空的（ZIP）。");
        if (zip.length > MAX_ZIP) {
            throw new IOException("压缩包太大（ZIP）：上限 " + MAX_ZIP + " 字节，实际 " + zip.length + " 字节。");
        }

        byte[] system = null;
        int entries = 0;
        int expanded = 0;

        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip))) {
            ZipEntry entry;
            while ((entry = in.getNextEntry()) != null) {
                if (++entries > MAX_ENTRIES) {
                    throw new IOException("压缩包里的文件太多（ZIP）：上限 " + MAX_ENTRIES + " 个。");
                }
                String kind = classify(entry.getName());
                int left = MAX_EXPANDED - expanded;
                if (entry.getSize() >= 0 && entry.getSize() > left) {
                    throw new IOException("压缩包展开后太大（ZIP）：上限 " + MAX_EXPANDED + " 字节。");
                }
                if (kind.equals("dir")) {
                    expanded += drain(in, left);
                    continue;
                }
                if (kind.equals("backup")) {
                    // The backup is not used, but reading it checks the archive and the size cap.
                    expanded += drain(in, left);
                    continue;
                }
                if (system != null) {
                    throw new IOException("压缩包里有多个 system 文件（more than one）。");
                }
                system = readEntry(in, left);
                expanded += system.length;
            }
        } catch (ZipException e) {
            throw new IOException("压缩包已损坏或 CRC 校验失败（ZIP）：" + e.getMessage(), e);
        }

        if (system == null) throw new IOException("压缩包里没有 system 文件（ZIP）。");
        return system;
    }

    /** Returns "system", "backup" or "dir" for an accepted name; throws for anything else. */
    private static String classify(String name) throws IOException {
        if (name == null || name.isEmpty()) throw new IOException("压缩包里有意外的文件（unexpected file）：空名称。");
        if (name.indexOf('\0') >= 0) throw new IOException("压缩包里的路径不安全（unsafe）：包含 NUL。");
        if (name.indexOf('\\') >= 0) throw new IOException("压缩包里的路径不安全（unsafe）：" + name);
        if (name.startsWith("/")) throw new IOException("压缩包里的路径不安全（unsafe）：" + name);
        if (name.indexOf(':') >= 0) throw new IOException("压缩包里的路径不安全（unsafe）：" + name);
        String[] parts = name.split("/", -1);
        for (String part : parts) {
            if (part.equals("..")) throw new IOException("压缩包里的路径不安全（unsafe）：" + name);
        }
        if (parts.length == 1) {
            if (parts[0].equals("system")) return "system";
            if (parts[0].equals("system_backup")) return "backup";
            if (parts[0].isEmpty()) return "dir";
            throw new IOException("压缩包里有意外的文件（unexpected file）：" + name);
        }
        if (parts.length == 2 && parts[0].equals(TITLE)) {
            if (parts[1].equals("system")) return "system";
            if (parts[1].equals("system_backup")) return "backup";
            if (parts[1].isEmpty()) return "dir";
        }
        throw new IOException("压缩包里有意外的文件（unexpected file）：" + name);
    }

    private static byte[] readEntry(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(SaveConverter.SIZE_MHGU, Math.max(limit, 0)));
        byte[] buffer = new byte[1 << 16];
        int total = 0;
        int n;
        while ((n = in.read(buffer)) > 0) {
            total += n;
            if (total > limit) throw new IOException("压缩包展开后太大（ZIP）：上限 " + MAX_EXPANDED + " 字节。");
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    private static int drain(InputStream in, int limit) throws IOException {
        byte[] buffer = new byte[1 << 16];
        int total = 0;
        int n;
        while ((n = in.read(buffer)) > 0) {
            total += n;
            if (total > limit) throw new IOException("压缩包展开后太大（ZIP）：上限 " + MAX_EXPANDED + " 字节。");
        }
        return total;
    }
}
