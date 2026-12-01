package com.gateway.license;

import java.security.PublicKey;

/**
 * 方法调用前的运行期校验闸门。
 * 轻量检查每次调用执行，完整校验按间隔节流。
 */
public final class JQuickRuntimeVerificationGate {

    private final JQuickProtectionState state;
    private final JQuickTrustedClock clock;
    private final PublicKey publicKey;
    private final JQuickIntegrityTransformer integrity;
    private final long checkIntervalNano;

    public JQuickRuntimeVerificationGate(JQuickProtectionState state, JQuickTrustedClock clock,
                                   PublicKey publicKey, JQuickIntegrityTransformer integrity) {
        this.state = state;
        this.clock = clock;
        this.publicKey = publicKey;
        this.integrity = integrity;
        this.checkIntervalNano = Math.max(1L, state.options().checkIntervalSeconds) * 1_000_000_000L;
    }

    /**
     * 方法调用前拦截入口，运行在业务热路径上。
     */
    public void beforeInvoke(String className, String methodName, Object[] args) {
        if (!isProtected(className)) return; // transformer 已过滤，此处再次确认

        if (state.state() == JQuickProtectionState.TAMPERED || state.state() == JQuickProtectionState.EXPIRED) {
            enforce(new JQuickLicenseEnforcementException("protection state invalid: " + state.state()));
            return;
        }
        if (!clock.checkMonotonic(state.options().clockMaxSkewMs)) {
            enforce(new JQuickLicenseEnforcementException("system clock rolled back"));
            return;
        }
        int max = state.license() != null ? state.license().maxConcurrency : Integer.MAX_VALUE;
        if (state.options().maxConcurrency != null) max = Math.min(max, state.options().maxConcurrency);
        if (state.enter() > max) {
            state.leave();
            enforce(new JQuickLicenseEnforcementException("max concurrency exceeded: " + max));
            return;
        }

        try { // 全量校验按节流周期执行
            if (state.needFullCheck(checkIntervalNano)) {
                fullVerify(className);
                state.markChecked();
            }
        } finally {
            // 方法出口的 leave() 由增强代码在 finally 中调用
            state.leave();
        }
    }

    /**
     * ASM 织入钩子：static void onMethodEnter(String, String)
     */
    public static void onMethodEnter(String className, String methodName) {
        JQuickRuntimeVerificationGate g = JQuickAgentBridge.GateHolder.get();
        if (g != null) g.beforeInvoke(className, methodName, null);
    }

    private void fullVerify(String className) {
        JQuickLicense lic = state.license();
        byte[] raw = state.licenseRaw();
        if (lic == null || raw == null) {
            throw new JQuickLicenseEnforcementException("license not bound");
        }
        try { // 1) 重验签
            JQuickLicenseCodec.verifySignature(raw, publicKey);
        } catch (JQuickLicenseEnforcementException e) {
            throw e;
        } catch (Exception e) {
            throw new JQuickLicenseEnforcementException("runtime license verify failed", e);
        }
        JQuickTrustedClock.TimeDecision td = clock.evaluate(lic, System.currentTimeMillis(), // 2) 时间时效
                state.options().graceHours);
        if (td.expired) {
            state.setState(JQuickProtectionState.EXPIRED);
            throw new JQuickLicenseEnforcementException("license expired at runtime: " + td.reason);
        }
        JQuickMachineFingerprint.Result fp = state.fingerprint(); // 3) 指纹一致性，使用启动快照
        if (fp == null || !lic.fingerprintMatches(fp.fingerprint)) {
            state.setState(JQuickProtectionState.TAMPERED);
            throw new JQuickLicenseEnforcementException("fingerprint mismatch at runtime");
        }
        String appVersion = System.getProperty("jquick.app.version", ""); // 4) 版本白名单
        if (!appVersion.isEmpty() && !lic.versionAllowed(appVersion)) {
            throw new JQuickLicenseEnforcementException("version not whitelisted: " + appVersion);
        }
        // 5) 完整性：bytecode hash 基线，待内核提供当前 bytes 后启用
        // integrity.verifyHash(className, currentBytesFromJvm);
    }

    private void enforce(JQuickLicenseEnforcementException e) {
        switch (state.options().expirePolicy) {
            case DENY:
                state.setState(JQuickProtectionState.TAMPERED);
                throw e;                       // 受控异常，由内核或业务入口捕获
            case ALERT:
                JQuickProtectLogger.warn("POLICY=ALERT, continuing: " + e.getMessage());
                break;
            case DEGRADE:
                state.setState(JQuickProtectionState.GRACE);
                JQuickProtectLogger.warn("POLICY=DEGRADE, limited mode: " + e.getMessage());
                break;
            default:
                throw e;
        }
    }

    private boolean isProtected(String className) {
        if (className == null) return false;
        if (className.startsWith("com.gateway.license.")) return false; // 不校验保护组件自身
        for (String p : state.options().protectedPackages) {
            if (!p.isEmpty() && className.startsWith(p)) return true;
        }
        return false;
    }
}
