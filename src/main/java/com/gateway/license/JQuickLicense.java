package com.gateway.license;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * License 数据模型，按字段名字典序序列化以保证签名可复现。
 */
public final class JQuickLicense {

    /**
     * 待激活标记：签发时写入该指纹，首次运行绑定本机 MAC
     */
    public static final String PENDING_ACTIVATION = "*";

    public String licenseId;
    public String subject;
    public String machineFingerprint;
    public String[] fingerprintAlts = new String[0]; // 备选指纹，用于云迁移或硬件更换；为空表示强绑定单指纹
    public long issuedAt;
    public long notBefore;
    public long notAfter;
    public int gracePeriodHours;
    public String[] modules = new String[0];
    public int maxConcurrency = Integer.MAX_VALUE;
    public String[] versionWhitelist = new String[0];
    public Map<String, String> features = new LinkedHashMap<String, String>();
    public String nonce;

    /**
     * 是否为待激活 License：机器绑定推迟到首次运行
     */
    public boolean isPendingActivation() {
        return PENDING_ACTIVATION.equals(machineFingerprint)
                || "PENDING_ACTIVATION".equals(machineFingerprint);
    }

    public boolean fingerprintMatches(String actual) {
        if (isPendingActivation()) return true; // 绑定由激活文件负责，不在此处校验
        if (JQuickMachineFingerprint.constantTimeEquals(actual, machineFingerprint)) return true;
        for (String alt : fingerprintAlts) {
            if (JQuickMachineFingerprint.constantTimeEquals(actual, alt)) return true;
        }
        return false;
    }

    public boolean moduleAllowed(String module) {
        if (modules == null || modules.length == 0) return true;
        for (String m : modules) if (m != null && m.equals(module)) return true;
        return false;
    }

    public boolean versionAllowed(String version) {
        if (versionWhitelist == null || versionWhitelist.length == 0) return true;
        for (String pattern : versionWhitelist) {
            if (globMatch(pattern, version)) return true;
        }
        return false;
    }

    private static boolean globMatch(String pattern, String value) {
        if (pattern == null || value == null) return false;
        if (pattern.equals(value)) return true;
        if (pattern.endsWith(".*")) {
            String prefix = pattern.substring(0, pattern.length() - 2);
            return value.equals(prefix) || value.startsWith(prefix + ".");
        }
        return false;
    }

    @Override public String toString() {
        return "JQuickLicense{id=" + licenseId + ", subject=" + subject + ", fp=" + machineFingerprint
                + ", notAfter=" + notAfter + ", graceHours=" + gracePeriodHours
                + ", modules=" + Arrays.toString(modules) + "}";
    }
}
