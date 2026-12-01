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
 * 密文格式：JQCLS001(8) + nonce(16) + iv(12) + ciphertext + tag(16)
 */
public final class JQuickClassCipher {

    public static final byte[] MAGIC = "JQCLS001".getBytes(StandardCharsets.US_ASCII);

    private static final int NONCE_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final int HEADER_LEN = MAGIC.length + NONCE_LEN + IV_LEN;
    private static final SecureRandom RANDOM = new SecureRandom();

    private JQuickClassCipher() {}

    /**
     * 判断字节数组是否为加密后的 class
     */
    public static boolean isEncrypted(byte[] data) {
        if (data == null || data.length < HEADER_LEN + 16) return false;
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) return false;
        }
        return true;
    }

    /**
     * 用 License 签名、机器指纹和文件头 nonce 派生 AES 密钥
     */
    public static SecretKeySpec deriveKey(String signatureBase64, String fingerprint, byte[] nonce) throws Exception {
        String seed = signatureBase64 + "|" + fingerprint + "|" + hex(nonce);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(seed.getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(digest, "AES");
    }

    /**
     * 加密 class 字节码，每次调用生成独立 nonce 与 iv
     */
    public static byte[] encrypt(byte[] plain, String signatureBase64, String fingerprint) throws Exception {
        byte[] nonce = new byte[NONCE_LEN];
        byte[] iv = new byte[IV_LEN];
        RANDOM.nextBytes(nonce);
        RANDOM.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // GCM 自带完整性校验
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(signatureBase64, fingerprint, nonce),
                new GCMParameterSpec(TAG_BITS, iv));
        byte[] sealed = cipher.doFinal(plain);

        ByteBuffer out = ByteBuffer.allocate(HEADER_LEN + sealed.length);
        out.put(MAGIC);
        out.put(nonce);
        out.put(iv);
        out.put(sealed);
        return out.array();
    }

    /**
     * 解密 class 字节码，tag 校验失败会抛出异常
     */
    public static byte[] decrypt(byte[] data, String signatureBase64, String fingerprint) throws Exception {
        if (!isEncrypted(data)) {
            throw new JQuickLicenseEnforcementException("class data is not encrypted");
        }
        ByteBuffer buf = ByteBuffer.wrap(data);
        byte[] magic = new byte[MAGIC.length];
        buf.get(magic);
        byte[] nonce = new byte[NONCE_LEN];
        buf.get(nonce);
        byte[] iv = new byte[IV_LEN];
        buf.get(iv);
        byte[] sealed = new byte[buf.remaining()];
        buf.get(sealed);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, deriveKey(signatureBase64, fingerprint, nonce),
                new GCMParameterSpec(TAG_BITS, iv));
        return cipher.doFinal(sealed);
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
