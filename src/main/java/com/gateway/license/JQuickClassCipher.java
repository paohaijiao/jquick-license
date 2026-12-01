package com.gateway.license;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * class 字节码的 AES-256-GCM 加解密。
 * V1(JQCLS001)：密钥 = SHA256(License签名|机器指纹|nonce)，构建期必须知道指纹
 * V2(JQCLS002)：密钥 = SHA256(License签名|nonce)，构建期不依赖指纹，机器绑定交给激活文件
 */
public final class JQuickClassCipher {

    /**
     * 旧格式魔数，兼容已加密的 class
     */
    public static final byte[] MAGIC_V1 = "JQCLS001".getBytes(StandardCharsets.US_ASCII);
    /**
     * 新格式魔数，构建期不需要指纹
     */
    public static final byte[] MAGIC_V2 = "JQCLS002".getBytes(StandardCharsets.US_ASCII);

    private static final int NONCE_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final int HEADER_LEN = MAGIC_V1.length + NONCE_LEN + IV_LEN;
    private static final SecureRandom RANDOM = new SecureRandom();

    private JQuickClassCipher() {}

    /**
     * 判断字节数组是否为加密后的 class
     */
    public static boolean isEncrypted(byte[] data) {
        return magicOf(data) != null;
    }

    /**
     * 新格式加密：构建期不需要机器指纹
     */
    public static byte[] encrypt(byte[] plain, String signatureBase64) throws Exception {
        return encryptInternal(plain, signatureBase64, null, MAGIC_V2);
    }

    /**
     * 旧格式加密：保留指纹派生，兼容历史流程
     */
    public static byte[] encrypt(byte[] plain, String signatureBase64, String fingerprint) throws Exception {
        if (fingerprint == null || fingerprint.isEmpty()) return encrypt(plain, signatureBase64);
        return encryptInternal(plain, signatureBase64, fingerprint, MAGIC_V1);
    }

    /**
     * 解密：按魔数自动选择密钥派生方式
     */
    public static byte[] decrypt(byte[] data, String signatureBase64, String fingerprint) throws Exception {
        byte[] magic = magicOf(data);
        if (magic == null) {
            throw new JQuickLicenseEnforcementException("class data is not encrypted");
        }
        ByteBuffer buf = ByteBuffer.wrap(data);
        buf.position(MAGIC_V1.length);
        byte[] nonce = new byte[NONCE_LEN];
        byte[] iv = new byte[IV_LEN];
        buf.get(nonce);
        buf.get(iv);
        byte[] sealed = new byte[buf.remaining()];
        buf.get(sealed);

        SecretKeySpec key = java.util.Arrays.equals(magic, MAGIC_V2)
                ? deriveKey(signatureBase64, nonce)
                : deriveKey(signatureBase64, fingerprint, nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
        return cipher.doFinal(sealed);
    }

    /**
     * 新格式密钥派生：只绑定 License 签名，构建与运行都可直接得到
     */
    public static SecretKeySpec deriveKey(String signatureBase64, byte[] nonce) throws Exception {
        String seed = signatureBase64 + "|" + hex(nonce);
        return toAesKey(seed);
    }

    /**
     * 旧格式密钥派生：额外绑定机器指纹
     */
    public static SecretKeySpec deriveKey(String signatureBase64, String fingerprint, byte[] nonce) throws Exception {
        String seed = signatureBase64 + "|" + fingerprint + "|" + hex(nonce);
        return toAesKey(seed);
    }

    private static byte[] encryptInternal(byte[] plain, String signatureBase64, String fingerprint, byte[] magic) throws Exception {
        byte[] nonce = new byte[NONCE_LEN];
        byte[] iv = new byte[IV_LEN];
        RANDOM.nextBytes(nonce);
        RANDOM.nextBytes(iv);

        SecretKeySpec key = fingerprint == null
                ? deriveKey(signatureBase64, nonce)
                : deriveKey(signatureBase64, fingerprint, nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // GCM 自带完整性校验
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
        byte[] sealed = cipher.doFinal(plain);

        ByteBuffer out = ByteBuffer.allocate(HEADER_LEN + sealed.length);
        out.put(magic);
        out.put(nonce);
        out.put(iv);
        out.put(sealed);
        return out.array();
    }

    private static byte[] magicOf(byte[] data) {
        if (data == null || data.length < HEADER_LEN + 16) return null;
        if (java.util.Arrays.equals(java.util.Arrays.copyOf(data, MAGIC_V1.length), MAGIC_V1)) return MAGIC_V1;
        if (java.util.Arrays.equals(java.util.Arrays.copyOf(data, MAGIC_V2.length), MAGIC_V2)) return MAGIC_V2;
        return null;
    }

    private static SecretKeySpec toAesKey(String seed) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(seed.getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(digest, "AES");
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xf, 16));
            sb.append(Character.forDigit(x & 0xf, 16));
        }
        return sb.toString();
    }
}
