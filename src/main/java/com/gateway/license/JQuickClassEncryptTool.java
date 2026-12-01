package com.gateway.license;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * 构建期字节码加密工具，仅在签发机运行。
 */
public final class JQuickClassEncryptTool {

    private JQuickClassEncryptTool() {}

    public static void main(String[] args) {
        try {
            run(args);
        } catch (Throwable t) {
            System.err.println("[jquick-license] encrypt failed: " + t.getMessage());
            t.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        if (args.length == 0 || "--help".equals(args[0])) {
            usage();
            return;
        }
        String command = args[0];
        Map<String, String> opt = parseOptions(args, 1);
        String licensePath = require(opt, "license");
        String fingerprint = opt.get("fingerprint");           // 不传则生成 V2 密文，构建期无需指纹
        String signature = JQuickLicenseCodec.readSignatureBase64(
                Files.readAllBytes(Paths.get(licensePath)));
        String[] includes = csv(opt.get("include"));
        String[] excludes = csv(opt.get("exclude"));
        if (includes.length == 0) {
            throw new IllegalArgumentException("--include is required");
        }

        String in = require(opt, "in");
        String out = require(opt, "out");
        int encrypted;
        if ("jar".equals(command)) {
            encrypted = encryptJar(Paths.get(in), Paths.get(out), signature, fingerprint, includes, excludes);
        } else if ("dir".equals(command)) {
            encrypted = encryptDir(Paths.get(in), Paths.get(out), signature, fingerprint, includes, excludes);
        } else {
            throw new IllegalArgumentException("unknown command: " + command);
        }
        System.out.println("[jquick-license] encrypted classes: " + encrypted);
        System.out.println("[jquick-license] cipher format: "
                + (fingerprint == null || fingerprint.isEmpty() ? "V2 (no fingerprint)" : "V1 (fingerprint bound)"));
        System.out.println("[jquick-license] output: " + out);
    }

    public static int encryptJar(Path in, Path out, String signature, String fingerprint,
                                 String[] includes, String[] excludes) throws Exception {
        int encrypted = 0;
        Path parent = out.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        ZipInputStream zin = new ZipInputStream(Files.newInputStream(in));
        ZipOutputStream zout = new ZipOutputStream(Files.newOutputStream(out));
        try {
            ZipEntry entry;
            byte[] buf = new byte[8192];
            while ((entry = zin.getNextEntry()) != null) {
                String name = entry.getName();
                byte[] data = readAll(zin, buf);
                String className = toClassName(name);
                if (className != null && shouldEncrypt(className, includes, excludes)) {
                    data = JQuickClassCipher.encrypt(data, signature, fingerprint);
                    encrypted++;
                }
                ZipEntry target = new ZipEntry(name);
                target.setTime(entry.getTime());
                target.setMethod(ZipEntry.DEFLATED);
                zout.putNextEntry(target);
                zout.write(data);
                zout.closeEntry();
                zin.closeEntry();
            }
        } finally {
            zout.close();
            zin.close();
        }
        return encrypted;
    }

    private static int encryptDir(Path in, Path out, String signature, String fingerprint,
                                  String[] includes, String[] excludes) throws Exception {
        final int[] count = new int[1];
        Files.walkFileTree(in, new java.nio.file.SimpleFileVisitor<Path>() {
            @Override
            public java.nio.file.FileVisitResult visitFile(Path file, java.nio.file.attribute.BasicFileAttributes attrs)
                    throws IOException {
                Path rel = in.relativize(file);
                Path target = out.resolve(rel);
                Files.createDirectories(target.getParent());
                byte[] data = Files.readAllBytes(file);
                String className = toClassName(rel.toString().replace(File.separatorChar, '/'));
                if (className != null && shouldEncrypt(className, includes, excludes)) {
                    try {
                        data = JQuickClassCipher.encrypt(data, signature, fingerprint);
                    } catch (Exception e) {
                        throw new IOException("encrypt failed: " + file, e);
                    }
                    count[0]++;
                }
                Files.write(target, data);
                return java.nio.file.FileVisitResult.CONTINUE;
            }
        });
        return count[0];
    }

    private static boolean shouldEncrypt(String className, String[] includes, String[] excludes) {
        for (String p : excludes) {
            if (!p.isEmpty() && className.startsWith(p)) return false;
        }
        for (String p : includes) {
            if (!p.isEmpty() && className.startsWith(p)) return true;
        }
        return false;
    }

    private static String toClassName(String entryName) {
        if (!entryName.endsWith(".class")) return null;
        if (entryName.startsWith("META-INF/")) return null;
        return entryName.substring(0, entryName.length() - 6).replace('/', '.');
    }

    private static byte[] readAll(InputStream in, byte[] buf) throws IOException {
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    public static Map<String, String> parseOptions(String[] args, int from) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        for (int i = from; i < args.length; i++) {
            String s = args[i];
            if (!s.startsWith("--")) continue;
            int eq = s.indexOf('=');
            if (eq > 0) {
                m.put(s.substring(2, eq), s.substring(eq + 1));
            } else if (i + 1 < args.length) {
                m.put(s.substring(2), args[++i]);
            } else {
                m.put(s.substring(2), "");
            }
        }
        return m;
    }

    private static String require(Map<String, String> opt, String key) {
        String v = opt.get(key);
        if (v == null || v.isEmpty()) throw new IllegalArgumentException("--" + key + " is required");
        return v;
    }

    public static String[] csv(String s) {
        if (s == null || s.trim().isEmpty()) return new String[0];
        String[] parts = s.split(",");
        List<String> out = new ArrayList<String>();
        for (String p : parts) {
            String v = p.trim();
            if (!v.isEmpty()) out.add(v);
        }
        return out.toArray(new String[0]);
    }

    private static void usage() {
        System.out.println("Usage:");
        System.out.println("  jar --in <app.jar> --out <app-enc.jar> --license <license.lic>"
                + " [--fingerprint <fp>] --include <pkg.prefix[,pkg2]> [--exclude <pkg.prefix>]");
        System.out.println("  dir --in <classes> --out <classes-enc> --license <license.lic>"
                + " [--fingerprint <fp>] --include <pkg.prefix[,pkg2]> [--exclude <pkg.prefix>]");
        System.out.println("  omit --fingerprint to use V2 cipher, which binds machine at first runtime");
    }
}
