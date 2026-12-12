// SPDX-License-Identifier: MIT
// Copyright (c) 2026 NovemLaurant
package io.github.morerokk.mhgurecomp;

import io.github.mhsave.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.*;
import java.util.*;

/** Disk operations only. No account data is stored in the game folder. */
final class CloudFiles {
    final File system, library;

    CloudFiles(File system, File library) {
        this.system = system;
        this.library = library;
    }

    static byte[] read(File file) throws IOException {
        try (FileInputStream stream = new FileInputStream(file)) {
            long n = stream.getChannel().size();
            if (n <= 0 || n > SaveArchive.MAX_ZIP) throw new IOException("文件为空或超过 16 MB");
            byte[] bytes = new byte[(int)n];
            new DataInputStream(stream).readFully(bytes);
            if (stream.read() != -1) throw new IOException("文件内容已改变");
            return bytes;
        }
    }

    static void check(byte[] bytes, boolean xx) throws IOException {
        if (xx) SaveConverter.requireMhxx(bytes);
        else SaveConverter.requireMhgu(bytes);
        int base = xx ? 0 : 36;
        ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int[] layout = xx ? new int[]{28, 0xb280, 0x126474, 0x244c34, 0x3633f4}
                          : new int[]{28, 0xb281, 0x18cc78, 0x2ac53c, 0x3cbe00};
        if (data.getInt(base) != 198) throw new IOException("不支持此存档版本");
        for (int i = 0; i < 3; i++)
            if ((bytes[base + 4 + i] & 0xfe) != 0) throw new IOException("角色槽标记错误");
        for (int i = 0; i < layout.length; i++)
            if (data.getInt(base + 8 + i * 4) != layout[i]) throw new IOException("存档分区表错误");
    }

    byte[] current() throws IOException {
        for (String file : new String[]{"system", "system_backup"})
            for (String ext : new String[]{".mhgu-tmp", ".mhgu-commit"})
                if (new File(system.getParentFile(), file + ext).exists())
                    throw new IOException("游戏正在保存，请稍后重试");
        byte[] old = read(system);
        check(old, false);
        return old;
    }

    private static void commit(File target, byte[] data) throws IOException {
        File tmp = File.createTempFile("cloud-", ".tmp", target.getParentFile());
        try {
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(data);
                out.getFD().sync();
            }
            if (!Arrays.equals(data, read(tmp))) throw new IOException("临时文件校验失败");
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            if (!Arrays.equals(data, read(target))) throw new IOException("文件回读失败，请检查本地备份");
        } finally {
            Files.deleteIfExists(tmp.toPath());
        }
    }

    File snapshot(String label, byte[] data) throws IOException {
        check(data, false);
        Files.createDirectories(library.toPath());
        String date = new java.text.SimpleDateFormat("yyyyMMdd_HHmmss", Locale.ROOT).format(new Date());
        File target = new File(library, label + "_" + date + "_" + UUID.randomUUID().toString().substring(0, 8) + ".zip");
        byte[] archive = ZipExporter.pack(data, new Date());
        if (!Arrays.equals(data, SaveArchive.extract(archive))) throw new IOException("备份校验失败");
        commit(target, archive);
        return target;
    }

    File download(String folder, byte[] zip) throws IOException {
        boolean xx = "MHXX".equals(folder);
        byte[] data = SaveArchive.extractRaw(zip);
        check(data, xx);
        if (xx) data = SaveConverter.toSwitch(data, current());
        return snapshot("from_" + folder, data);
    }

    void restore(File archive, boolean backup) throws IOException {
        byte[] data = SaveArchive.extractRaw(read(archive));
        boolean xx = data.length == SaveConverter.SIZE_MHXX;
        check(data, xx);
        byte[] old = current();
        if (xx) data = SaveConverter.toSwitch(data, old);
        check(data, false);
        if (backup) snapshot("backup", old);
        if (!Arrays.equals(old, current())) throw new IOException("游戏存档已改变，已取消覆盖");
        commit(system, data);
    }
}
