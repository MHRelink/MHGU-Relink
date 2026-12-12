// SPDX-License-Identifier: MIT
package io.github.morerokk.mhgurecomp;

import io.github.mhsave.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public final class Check {
    private static void same(byte[] a, byte[] b) {
        if (!Arrays.equals(a,b)) throw new AssertionError("byte mismatch");
    }

    public static void main(String[] args) throws Exception {
        for (String arg : args) {
            Path work = Paths.get(arg);
            byte[] xx = Files.readAllBytes(work.resolve("xx"));
            byte[] gu = Files.readAllBytes(work.resolve("gu"));
            byte[] toGU = SaveConverter.toSwitch(xx,gu);
            byte[] toXX = SaveConverter.to3ds(gu,xx);
            same(toGU, Files.readAllBytes(work.resolve("rust-gu")));
            same(toXX, Files.readAllBytes(work.resolve("rust-xx")));
            same(xx, SaveConverter.to3ds(toGU,xx));
            same(xx, Files.readAllBytes(work.resolve("xx")));
            same(gu, Files.readAllBytes(work.resolve("gu")));

            Path temp = Files.createTempDirectory(work,"java-");
            File system = temp.resolve("system").toFile();
            Files.write(system.toPath(),gu);
            CloudFiles files = new CloudFiles(system,temp.resolve("local").toFile());
            File downloaded = files.download("MHXX", Files.readAllBytes(work.resolve("xx.zip")));
            same(toGU,SaveArchive.extract(CloudFiles.read(downloaded)));
            File guCopy = files.download("MHGU",Files.readAllBytes(work.resolve("gu.zip")));
            same(gu,SaveArchive.extract(CloudFiles.read(guCopy)));
            Path busy = temp.resolve("system.mhgu-tmp");
            Files.createFile(busy);
            try { files.restore(downloaded,true); throw new AssertionError("busy"); }
            catch (IOException expected) { same(gu,CloudFiles.read(system)); }
            Files.delete(busy);
            files.restore(downloaded,true);
            same(toGU,files.current());
            File[] backups = files.library.listFiles(f->f.getName().startsWith("backup_"));
            if (backups.length != 1) throw new AssertionError("backup");
            files.restore(backups[0],false);
            same(gu,files.current());
            byte[] corrupted = CloudFiles.read(downloaded);
            corrupted[corrupted.length/2] ^= 1;
            Files.write(downloaded.toPath(),corrupted);
            try { files.restore(downloaded,false); throw new AssertionError("bad CRC"); }
            catch (IOException expected) { same(gu,files.current()); }
        }
        System.out.println("Java / Rust bytewise parity, ZIP, restore and rollback checks: "+args.length);
    }
}
