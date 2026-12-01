package com.gateway.license;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

/**
 * 在 class 定义前解密字节码。
 */
public final class JQuickDecryptTransformer implements ClassFileTransformer {

    private final String signatureBase64;
    private final String fingerprint;

    public JQuickDecryptTransformer(String signatureBase64, String fingerprint) {
        this.signatureBase64 = signatureBase64;
        this.fingerprint = fingerprint;
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain pd, byte[] classfileBuffer) {
        if (!JQuickClassCipher.isEncrypted(classfileBuffer)) return null;
        try {
            return JQuickClassCipher.decrypt(classfileBuffer, signatureBase64, fingerprint);
        } catch (JQuickLicenseEnforcementException e) {
            throw e;
        } catch (Throwable t) {
            throw new JQuickLicenseEnforcementException("class decryption failed: " + className, t);
        }
    }
}
