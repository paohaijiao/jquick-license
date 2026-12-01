package com.gateway.license;

import java.lang.instrument.Instrumentation;

/**
 * 自包含 javaagent 入口，兼容 premain 与 agentmain。
 */
public final class JQuickLicenseAgent {

    private JQuickLicenseAgent() {}

    public static void premain(String args, Instrumentation inst) {
        start(args, inst);
    }

    public static void agentmain(String args, Instrumentation inst) {
        start(args, inst);
    }

    private static void start(String args, Instrumentation inst) {
        try {
            String rawArgs = args == null ? "" : args;
            System.setProperty("jquick.protect.args", rawArgs);

            JQuickProtectOptions opt = JQuickProtectOptions.parse(JQuickAgentBridge.wrapEnvironment(null));
            JQuickProtectLogger.configure(opt.logFile);
            JQuickProtectLogger.info("JQuickLicenseAgent start, policy=" + opt.expirePolicy);

            JQuickHubProtectPlugin plugin = new JQuickHubProtectPlugin();
            plugin.init(null);
            if (opt.printFingerprint) return;

            JQuickAgentBridge.attach(inst);

            JQuickProtectionState state = plugin.state();
            if (state != null && state.licenseRaw() != null && state.fingerprint() != null) {
                String signature = JQuickLicenseCodec.readSignatureBase64(state.licenseRaw());
                JQuickDecryptTransformer decryptor =
                        new JQuickDecryptTransformer(signature, state.fingerprint().fingerprint);
                inst.addTransformer(decryptor); // 先解密，再叠加完整性增强
                JQuickProtectLogger.info("class decryptor registered");
            } else {
                JQuickProtectLogger.warn("license not bound; encrypted classes cannot be decrypted");
            }

            plugin.onAfterPluginLoad();
        } catch (Throwable t) {
            JQuickProtectLogger.error("agent start failed", t);
            throw new JQuickLicenseEnforcementException("JQuickLicenseAgent start failed: " + t.getMessage(), t);
        }
    }
}
