package com.gateway.license;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * 插件与运行期闸门共享的授权状态。
 */
public final class JQuickProtectionState {

    public static final int UNBOUND = 0;
    public static final int ACTIVE = 1;
    public static final int GRACE = 2;
    public static final int EXPIRED = 3;
    public static final int TAMPERED = 4;

    private final JQuickProtectOptions options;
    private volatile int state = UNBOUND;
    private volatile JQuickLicense license;
    private volatile byte[] licenseRaw;
    private volatile long lastFullCheckNano = 0L;
    private final AtomicInteger concurrent = new AtomicInteger();
    private volatile JQuickMachineFingerprint.Result fingerprint;

    JQuickProtectionState(JQuickProtectOptions options) { this.options = options; }

    public JQuickProtectOptions options() { return options; }
    public int state() { return state; }
    public void setState(int s) { this.state = s; }
    public JQuickLicense license() { return license; }
    public byte[] licenseRaw() { return licenseRaw; }
    public JQuickMachineFingerprint.Result fingerprint() { return fingerprint; }
    public void setFingerprint(JQuickMachineFingerprint.Result r) { this.fingerprint = r; }

    public void bind(JQuickLicense lic, byte[] raw) { this.license = lic; this.licenseRaw = raw; }

    public boolean needFullCheck(long intervalNano) {
        if (lastFullCheckNano == 0L) return true;
        return (System.nanoTime() - lastFullCheckNano) >= intervalNano;
    }
    public void markChecked() { lastFullCheckNano = System.nanoTime(); }

    /**
     * 并发计数：进入受保护方法时 +1，退出时 -1（Gate 织入 finally 时需要）
     */
    public int enter() { return concurrent.incrementAndGet(); }
    public int leave() { return concurrent.decrementAndGet(); }
    public int concurrent() { return concurrent.get(); }
}
