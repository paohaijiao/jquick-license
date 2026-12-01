package com.gateway.license;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 提供 NTP 校时与时钟回拨检测。
 * NTP 不可达时退回本地时间，避免因网络问题误拒绝合法授权。
 */
public final class JQuickTrustedClock {

    public static final class TimeDecision {
        public final boolean expired;
        public final boolean inGrace;
        public final long effectiveNowMs;
        public final String reason;
        TimeDecision(boolean expired, boolean inGrace, long now, String reason) {
            this.expired = expired; this.inGrace = inGrace;
            this.effectiveNowMs = now; this.reason = reason;
        }
    }

    private final Object lock = new Object();
    private volatile long maxObservedTrustedMs = 0L;
    private volatile long lastNtpSyncMs = 0L;

    /**
     * 初始化：尝试 NTP 同步，返回可信时间
     */
    public long synchronize(boolean ntpEnabled, String serversCsv, long maxSkewMs) {
        long local = System.currentTimeMillis();
        if (!ntpEnabled || serversCsv == null || serversCsv.trim().isEmpty()) {
            updateMax(local);
            return local;
        }
        Long ntp = queryMedianNtpTime(serversCsv.split(","), 1500);
        if (ntp == null) {
            JQuickProtectLogger.warn("NTP sync failed; falling back to local clock (best-effort)");
            updateMax(local);
            return local;
        }
        long skew = Math.abs(ntp - local);
        if (skew > maxSkewMs) {
            JQuickProtectLogger.warn("local clock skew=" + skew + "ms > " + maxSkewMs
                    + "ms; using NTP time (possible tampering)");
            updateMax(ntp);
            return ntp;
        }
        updateMax(ntp);
        return ntp;
    }

    /**
     * 时效判定：notAfter + 宽限期。
     * 取 license 与 agent 参数的较小宽限期。
     */
    public TimeDecision evaluate(JQuickLicense lic, long effectiveNowMs, Integer graceOverrideHours) {
        int graceHours = lic.gracePeriodHours;
        if (graceOverrideHours != null) graceHours = Math.min(graceHours, graceOverrideHours);
        long graceMs = Math.max(0, graceHours) * 3600L * 1000L;

        if (effectiveNowMs < lic.notBefore) {
            return new TimeDecision(true, false, effectiveNowMs, "license not yet valid");
        }
        if (effectiveNowMs <= lic.notAfter) {
            return new TimeDecision(false, false, effectiveNowMs, "valid");
        }
        if (effectiveNowMs <= lic.notAfter + graceMs) {
            return new TimeDecision(false, true, effectiveNowMs,
                    "in grace period until " + (lic.notAfter + graceMs));
        }
        return new TimeDecision(true, false, effectiveNowMs, "expired (grace exhausted)");
    }

    /**
     * 运行期回拨检测：系统时间小于已观测最大可信时间则告警/拒绝
     */
    public boolean checkMonotonic(long maxSkewMs) {
        long local = System.currentTimeMillis();
        long max = maxObservedTrustedMs;
        if (max > 0 && local < max - maxSkewMs) {
            JQuickProtectLogger.warn("system clock rolled back: local=" + local + " maxTrusted=" + max);
            return false;
        }
        return true;
    }

    private void updateMax(long t) {
        synchronized (lock) {
            if (t > maxObservedTrustedMs) maxObservedTrustedMs = t;
            lastNtpSyncMs = System.nanoTime();
        }
    }

    /**
     * SNTP 客户端：UDP 123，RFC 4330 偏移计算
     */
    private static Long queryMedianNtpTime(String[] servers, int timeoutMs) {
        List<Long> samples = new ArrayList<Long>();
        for (String host : servers) {
            if (host == null || host.trim().isEmpty()) continue;
            try {
                long t1 = System.currentTimeMillis();
                byte[] req = new byte[48];
                req[0] = 0x1B; // LI=0, VN=3, Mode=3(client)
                DatagramSocket socket = new DatagramSocket();
                try {
                    socket.setSoTimeout(timeoutMs);
                    InetAddress addr = InetAddress.getByName(host.trim());
                    socket.send(new DatagramPacket(req, req.length, addr, 123));
                    byte[] resp = new byte[48];
                    DatagramPacket dp = new DatagramPacket(resp, resp.length);
                    socket.receive(dp);
                    long t4 = System.currentTimeMillis();
                    long secs = readLong(resp, 40);
                    long frac = readLong(resp, 44);
                    if (secs == 0) continue;
                    long ntpMs = secs * 1000L + (frac * 1000L / 0x100000000L);
                    long rtt = t4 - t1;
                    samples.add(ntpMs + rtt / 2); // 半 RTT 补偿
                } finally {
                    socket.close();
                }
            } catch (Exception e) {
                JQuickProtectLogger.log("DEBUG", "NTP query failed for " + host + ": " + e.getMessage(), null);
            }
        }
        if (samples.isEmpty()) return null;
        Collections.sort(samples);
        return samples.get(samples.size() / 2); // 中位数
    }

    private static long readLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[off + i] & 0xFFL);
        return v;
    }
}
