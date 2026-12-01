package com.gateway.license;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PublicKey;

/**
 * 通过 SPI 注册到 jquick-agent 的授权保护插件。
 * init 完成启动校验，onAfterPluginLoad 注册字节码增强与运行期闸门。
 */
public final class JQuickHubProtectPlugin {

    private static final String PUBLIC_KEY_BASE64 = loadEmbeddedKey(); // 由 JQuickLicenseTool genkeypair 生成后粘贴到 resources/public.key

    private JQuickProtectionState state;
    private JQuickTrustedClock clock;
    private PublicKey publicKey;
    private JQuickIntegrityTransformer transformer;

    /**
     * 当前授权状态，供 javaagent 入口派生字节码密钥
     */
    public JQuickProtectionState state() {
        return state;
    }

    /**
     * 等价于 JQuickPlugin.init(JQuickEnvironment env)
     */
    public void init(Object realEnv) {
        JQuickAgentBridge.Env env = JQuickAgentBridge.wrapEnvironment(realEnv);
        JQuickProtectOptions opt = JQuickProtectOptions.parse(env);
        JQuickProtectLogger.configure(opt.logFile);
        state = new JQuickProtectionState(opt);
        clock = new JQuickTrustedClock();

        JQuickProtectLogger.info("JQuickHubProtectPlugin init, policy=" + opt.expirePolicy);

        if (opt.printFingerprint) { // 指纹模式：输出后返回，不做门禁
            JQuickMachineFingerprint.Result fp = JQuickMachineFingerprint.collect(0, 2000L);
            System.out.println("=== machine fingerprint (send to license issuer) ===");
            System.out.println(JQuickMachineFingerprint.describe(fp));
            return;
        }

        try {
            String keyBase64 = PUBLIC_KEY_BASE64;
            if (keyBase64.isEmpty() && !opt.publicKeyPath.isEmpty()) {
                keyBase64 = new String(Files.readAllBytes(Paths.get(opt.publicKeyPath)), "UTF-8").trim();
            }
            publicKey = JQuickLicenseCodec.loadPublicKey(keyBase64);
            File licFile = new File(opt.licensePath);
            if (!licFile.isFile()) {
                throw new JQuickLicenseEnforcementException("license file not found: " + opt.licensePath);
            }
            byte[] raw = Files.readAllBytes(licFile.toPath());
            JQuickLicense lic = JQuickLicenseCodec.verifyAndDecode(raw, publicKey);   // 验签 + 解析

            long now = clock.synchronize(opt.ntpEnabled, opt.ntpServers, opt.clockMaxSkewMs);
            JQuickTrustedClock.TimeDecision td = clock.evaluate(lic, now, opt.graceHours);
            if (td.expired) {
                throw new JQuickLicenseEnforcementException("license time check failed: " + td.reason);
            }

            JQuickMachineFingerprint.Result fp = collectFingerprint(opt);
            if (lic.isPendingActivation()) {
                String signature = JQuickLicenseCodec.readSignatureBase64(raw);
                String activated = JQuickActivationStore.read(opt.activationFile, lic.licenseId, signature);
                if (activated == null) {
                    JQuickActivationStore.write(opt.activationFile, lic.licenseId, fp.fingerprint, signature); // 首次运行绑定
                    JQuickProtectLogger.info("first activation bound: " + fp.fingerprint);
                } else if (!JQuickMachineFingerprint.constantTimeEquals(activated, fp.fingerprint)) {
                    throw new JQuickLicenseEnforcementException(
                            "activated machine mismatch: bound=" + activated + " actual=" + fp.fingerprint);
                } else {
                    JQuickProtectLogger.info("activation reused: " + activated);
                }
            } else if (!lic.fingerprintMatches(fp.fingerprint)) {
                throw new JQuickLicenseEnforcementException(
                        "machine fingerprint mismatch: license=" + lic.machineFingerprint
                                + " actual=" + fp.fingerprint);
            }

            state.bind(lic, raw);
            state.setFingerprint(fp);
            state.setState(td.inGrace ? JQuickProtectionState.GRACE : JQuickProtectionState.ACTIVE);
            JQuickProtectLogger.info("license OK: " + lic + " (fingerprint factors=" + fp.availableCount + ")");

        } catch (JQuickLicenseEnforcementException le) {
            enforceStartup(le, opt);
        } catch (Throwable t) {
            JQuickProtectLogger.error("protect init internal error (fail-safe)", t); // 内部异常不外溢
            enforceStartup(new JQuickLicenseEnforcementException("internal error: " + t.getClass().getSimpleName()), opt);
        }
    }

    /**
     * 按配置采集完整指纹或仅 MAC 指纹
     */
    private static JQuickMachineFingerprint.Result collectFingerprint(JQuickProtectOptions opt) {
        if ("mac".equals(opt.fingerprintSource)) {
            return JQuickMachineFingerprint.collectMacOnly(2000L);
        }
        return JQuickMachineFingerprint.collect(opt.minFactors, 2000L);
    }

    /**
     * 等价于 JQuickPlugin.onAfterPluginLoad()
     */
    public void onAfterPluginLoad() {
        if (state == null || state.license() == null) return;   // 未通过门禁，不注册增强
        try {
            transformer = new JQuickIntegrityTransformer(state.options().protectedPackages);
            JQuickAgentBridge.registerTransformer(null, transformer);

            JQuickRuntimeVerificationGate gate =
                    new JQuickRuntimeVerificationGate(state, clock, publicKey, transformer);
            JQuickAgentBridge.registerGate(null, gate);

            JQuickAgentBridge.registerClassloadBlacklist(null);
            JQuickProtectLogger.info("gate + transformer + classload blacklist registered");
        } catch (Throwable t) {
            JQuickProtectLogger.error("failed to register protection hooks (fail-safe)", t);
            if (state.options().expirePolicy == JQuickProtectOptions.ExpirePolicy.DENY) {
                throw new JQuickLicenseEnforcementException("protection hooks registration failed", t);
            }
        }
    }

    /**
     * 启动期策略执行
     */
    private void enforceStartup(JQuickLicenseEnforcementException e, JQuickProtectOptions opt) {
        switch (opt.expirePolicy) {
            case DENY:
                JQuickProtectLogger.error("DENY: refusing to start business code - " + e.getMessage(), e);
                throw e; // 受控拒绝，由内核捕获后终止业务
            case ALERT:
                JQuickProtectLogger.warn("ALERT: continuing startup despite - " + e.getMessage());
                break;
            case DEGRADE:
                JQuickProtectLogger.warn("DEGRADE: entering limited mode - " + e.getMessage());
                state.setState(JQuickProtectionState.GRACE);
                break;
            default:
                throw e;
        }
    }

    private static String loadEmbeddedKey() {
        try {
            java.io.InputStream in = JQuickHubProtectPlugin.class.getResourceAsStream("/public.key");
            if (in == null) return "";
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            in.close();
            return new String(bos.toByteArray(), "UTF-8").trim();
        } catch (Exception e) {
            return "";
        }
    }
}
