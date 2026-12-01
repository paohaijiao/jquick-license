package com.gateway.license;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.net.NetworkInterface;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/**
 * 采集 CPU、主板、UUID、磁盘与 MAC 等因子生成机器指纹。
 * 外部命令逐项超时并降级，指纹在 JVM 内缓存。
 */
public final class JQuickMachineFingerprint {

    public static final String UNAVAILABLE = "UNAVAILABLE";

    public static final class Result {
        public final String fingerprint;
        public final Map<String, String> factors;
        public final int availableCount;
        Result(String fingerprint, Map<String, String> factors, int available) {
            this.fingerprint = fingerprint;
            this.factors = Collections.unmodifiableMap(factors);
            this.availableCount = available;
        }
    }

    private static volatile Result cached;

    private JQuickMachineFingerprint() {}

    /**
     * 采集（带 JVM 内缓存）
     */
    public static Result collect(int minFactors, long commandTimeoutMs) {
        if (cached != null) return cached;
        synchronized (JQuickMachineFingerprint.class) {
            if (cached != null) return cached;

            Map<String, String> raw = new LinkedHashMap<String, String>();
            raw.put("cpu",   firstNonEmpty(
                    cmd(commandTimeoutMs, "sh", "-c", "grep -m1 -i 'Serial' /proc/cpuinfo | cut -d: -f2"),
                    cmd(commandTimeoutMs, "cmd", "/c", "wmic cpu get ProcessorId /value")));
            raw.put("board", firstNonEmpty(
                    cmd(commandTimeoutMs, "dmidecode", "-s", "baseboard-serial-number"),
                    cmd(commandTimeoutMs, "cmd", "/c", "wmic baseboard get SerialNumber /value")));
            raw.put("uuid",  firstNonEmpty(
                    readFirstLine("/etc/machine-id"),
                    readFirstLine("/var/lib/dbus/machine-id"),
                    cmd(commandTimeoutMs, "cmd", "/c", "wmic csproduct get UUID /value")));
            raw.put("disk",  firstNonEmpty(
                    cmd(commandTimeoutMs, "lsblk", "-no", "SERIAL"),
                    cmd(commandTimeoutMs, "cmd", "/c", "wmic diskdrive get SerialNumber /value")));
            raw.put("mac",   normalizedMacs());

            Map<String, String> normalized = new TreeMap<String, String>(); // 归一化：去空白、转大写、过滤无效值
            int available = 0;
            for (Map.Entry<String, String> e : raw.entrySet()) {
                String v = normalize(e.getValue());
                if (v == null) v = UNAVAILABLE; else available++;
                normalized.put(e.getKey(), v);
            }
            if (minFactors > 0 && available < minFactors) {
                throw new JQuickLicenseEnforcementException(
                        "fingerprint factors insufficient: " + available + " < " + minFactors
                                + " (facts=" + normalized + ")");
            }

            StringBuilder canonical = new StringBuilder();
            for (Map.Entry<String, String> e : normalized.entrySet()) {
                if (canonical.length() > 0) canonical.append('|');
                canonical.append(e.getKey()).append('=').append(e.getValue());
            }
            Result r = new Result(sha256Hex(canonical.toString()), normalized, available);
            cached = r;
            return r;
        }
    }

    /**
     * 仅采集 MAC 生成指纹，适用于容器首次绑定场景
     */
    public static Result collectMacOnly(long commandTimeoutMs) {
        String v = normalize(normalizedMacs());
        if (v == null) {
            throw new JQuickLicenseEnforcementException("MAC address unavailable; cannot bind by MAC");
        }
        Map<String, String> factors = new TreeMap<String, String>();
        factors.put("mac", v);
        return new Result(sha256Hex("mac=" + v), factors, 1);
    }

    /**
     * 仅用于调试/签发采集：打印各因子与指纹
     */
    public static String describe(Result r) {
        StringBuilder sb = new StringBuilder();
        sb.append("machineFingerprint=").append(r.fingerprint).append('\n');
        for (Map.Entry<String, String> e : r.factors.entrySet()) {
            sb.append("  ").append(e.getKey()).append('=').append(e.getValue()).append('\n');
        }
        return sb.toString();
    }

    // ---------- helpers ----------

    private static String normalizedMacs() {
        List<String> macs = new ArrayList<String>();
        try {
            Enumeration<NetworkInterface> nis = NetworkInterface.getNetworkInterfaces();
            if (nis != null) {
                while (nis.hasMoreElements()) {
                    NetworkInterface ni = nis.nextElement();
                    if (ni.isLoopback() || !ni.isUp()) continue;
                    byte[] hw = ni.getHardwareAddress();
                    if (hw == null || hw.length == 0) continue;
                    StringBuilder sb = new StringBuilder();
                    for (byte b : hw) sb.append(String.format("%02X", b));
                    String mac = sb.toString();
                    if ("000000000000".equals(mac)) continue;   // 虚拟/占位 MAC
                    macs.add(mac);
                }
            }
        } catch (Exception ignored) {
            return UNAVAILABLE;
        }
        if (macs.isEmpty()) return UNAVAILABLE;
        Collections.sort(macs); // 稳定排序，消除网卡枚举顺序差异
        StringBuilder sb = new StringBuilder();
        for (String m : macs) { if (sb.length() > 0) sb.append(','); sb.append(m); }
        return sb.toString();
    }

    private static String firstNonEmpty(String... candidates) {
        for (String s : candidates) {
            if (s != null && !s.trim().isEmpty()) return s.trim();
        }
        return UNAVAILABLE;
    }

    private static String normalize(String v) {
        if (v == null) return null;
        String s = v.replaceAll("[\\r\\n\\t]+", " ").replaceAll("\\s+", " ").trim().toUpperCase(Locale.ROOT);
        return (s.isEmpty() || UNAVAILABLE.equals(s)) ? null : s;
    }

    private static String readFirstLine(String path) {
        File f = new File(path);
        if (!f.isFile()) return UNAVAILABLE;
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(new FileInputStream(f), Charset.forName("UTF-8")));
            String line = r.readLine();
            return (line == null || line.trim().isEmpty()) ? UNAVAILABLE : line.trim();
        } catch (Exception e) {
            return UNAVAILABLE;
        } finally {
            if (r != null) try { r.close(); } catch (Exception ignored) {}
        }
    }

    /**
     * 执行外部命令，独立进程并设置超时。
     */
    private static String cmd(long timeoutMs, String... command) {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            p = pb.start();
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), Charset.forName("UTF-8")));
            String line = r.readLine();
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                return UNAVAILABLE;
            }
            return (line == null || line.trim().isEmpty()) ? UNAVAILABLE : line.trim();
        } catch (Exception e) {
            return UNAVAILABLE;
        } finally {
            if (p != null) p.destroy();
        }
    }

    private static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(s.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new JQuickLicenseEnforcementException("SHA-256 unavailable", e);
        }
    }

    /**
     * 常量时间比较，防时序侧信道
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        byte[] ba = a.getBytes(), bb = b.getBytes();
        if (ba.length != bb.length) return false;
        int r = 0;
        for (int i = 0; i < ba.length; i++) r |= ba[i] ^ bb[i];
        return r == 0;
    }
}
