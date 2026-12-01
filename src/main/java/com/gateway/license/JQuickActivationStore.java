package com.gateway.license;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * 首次运行机器绑定文件：三行文本（魔数 / JSON Base64 / HMAC Base64）。
 * HMAC 密钥从 License 签名派生，无法在不改签名的情况下篡改绑定结果。
 */
public final class JQuickActivationStore {

    private static final String MAGIC = "JQACT1";

    private JQuickActivationStore() {}

    /**
     * 读取已激活指纹；文件不存在返回 null，校验失败抛出异常
     */
    public static String read(String path, String licenseId, String signatureBase64) throws Exception {
        Path file = Paths.get(path);
        if (!Files.isRegularFile(file)) return null;

        String text = new String(Files.readAllBytes(file), StandardCharsets.UTF_8).trim();
        String[] lines = text.split("\\r?\\n");
        if (lines.length < 3 || !MAGIC.equals(lines[0].trim())) {
            throw new JQuickLicenseEnforcementException("activation file format invalid: " + path);
        }
        byte[] jsonBytes;
        byte[] hmacBytes;
        try {
            jsonBytes = Base64.getDecoder().decode(lines[1].trim());
            hmacBytes = Base64.getDecoder().decode(lines[2].trim());
        } catch (IllegalArgumentException e) {
            throw new JQuickLicenseEnforcementException("activation file base64 invalid", e);
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret(signatureBase64, licenseId), "HmacSHA256"));
        byte[] expected = mac.doFinal(jsonBytes);
        if (!MessageDigest.isEqual(expected, hmacBytes)) {
            throw new JQuickLicenseEnforcementException("activation file HMAC check FAILED: " + path);
        }

        Map<String, Object> obj = JQuickLicenseCodec.Json.parse(new String(jsonBytes, StandardCharsets.UTF_8));
        String boundLicenseId = JQuickLicenseCodec.Json.str(obj.get("licenseId"));
        String fingerprint = JQuickLicenseCodec.Json.str(obj.get("fingerprint"));
        if (!licenseId.equals(boundLicenseId) || fingerprint == null || fingerprint.isEmpty()) {
            throw new JQuickLicenseEnforcementException("activation file does not match licenseId: " + licenseId);
        }
        return fingerprint;
    }

    /**
     * 写入首次绑定结果，父目录会自动创建
     */
    public static void write(String path, String licenseId, String fingerprint,
                             String signatureBase64) throws Exception {
        Map<String, Object> m = new TreeMap<String, Object>();
        m.put("licenseId", licenseId);
        m.put("fingerprint", fingerprint);
        m.put("activatedAt", System.currentTimeMillis());
        m.put("nonce", UUID.randomUUID().toString());
        byte[] jsonBytes = JQuickLicenseCodec.Json.stringify(m).getBytes(StandardCharsets.UTF_8);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret(signatureBase64, licenseId), "HmacSHA256"));
        byte[] hmacBytes = mac.doFinal(jsonBytes);

        StringBuilder sb = new StringBuilder();
        sb.append(MAGIC).append('\n');
        sb.append(Base64.getEncoder().encodeToString(jsonBytes)).append('\n');
        sb.append(Base64.getEncoder().encodeToString(hmacBytes)).append('\n');

        Path file = Paths.get(path);
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        Files.write(file, sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * HMAC 密钥：License 签名 + licenseId 参与派生
     */
    private static byte[] secret(String signatureBase64, String licenseId) throws Exception {
        String seed = MAGIC + "|" + signatureBase64 + "|" + licenseId;
        return MessageDigest.getInstance("SHA-256").digest(seed.getBytes(StandardCharsets.UTF_8));
    }
}
