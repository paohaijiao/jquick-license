package com.gateway.license;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 解析 -javaagent 参数与 jquick.protect.* 系统属性。
 */
public final class JQuickProtectOptions {

    public enum ExpirePolicy { DENY, ALERT, DEGRADE }

    public String licensePath = "./license.lic";
    public String publicKeyPath = "";
    public Integer graceHours;                 // null 表示沿用 license 内值
    public ExpirePolicy expirePolicy = ExpirePolicy.DENY;
    public boolean ntpEnabled = false;
    public String ntpServers = "pool.ntp.org,time.aliyun.com";
    public long clockMaxSkewMs = 300000L;
    public int minFactors = 2;
    public String[] protectedPackages = new String[0];
    public long checkIntervalSeconds = 60L;
    public Integer maxConcurrency;             // null 表示沿用 license 内值
    public boolean printFingerprint = false;
    public String activationFile = "./activation.dat";     // 首次运行绑定结果，需持久化挂载
    public String fingerprintSource = "full";              // full | mac
    public String logFile = System.getProperty("user.home") + "/.jquick-hub/protect.log";

    private JQuickProtectOptions() {}

    public static JQuickProtectOptions parse(JQuickAgentBridge.Env env) {
        Map<String, String> kv = new LinkedHashMap<String, String>();
        kv.putAll(env.arguments());                                   // -javaagent 参数
        for (Map.Entry<Object, Object> e : System.getProperties().entrySet()) { // 系统属性优先级更高
            String k = String.valueOf(e.getKey());
            if (k.startsWith("jquick.protect.")) {
                kv.put(k.substring("jquick.protect.".length()), String.valueOf(e.getValue()));
            }
        }

        JQuickProtectOptions o = new JQuickProtectOptions();
        o.licensePath        = str(kv, "license", o.licensePath);
        o.publicKeyPath      = str(kv, "publicKey", o.publicKeyPath);
        o.graceHours         = intOrNull(kv, "graceHours");
        o.expirePolicy       = parsePolicy(str(kv, "expirePolicy", "DENY"));
        o.ntpEnabled         = bool(kv, "ntp", false);
        o.ntpServers         = str(kv, "ntpServers", o.ntpServers);
        o.clockMaxSkewMs     = longOf(kv, "clockMaxSkewMs", o.clockMaxSkewMs);
        o.minFactors         = (int) longOf(kv, "minFactors", o.minFactors);
        o.protectedPackages  = csv(str(kv, "protectedPackages", ""));
        o.checkIntervalSeconds = longOf(kv, "checkIntervalSeconds", o.checkIntervalSeconds);
        o.maxConcurrency     = intOrNull(kv, "maxConcurrency");
        o.printFingerprint   = bool(kv, "printFingerprint", false);
        o.activationFile     = str(kv, "activationFile", o.activationFile);
        o.fingerprintSource  = str(kv, "fingerprintSource", o.fingerprintSource).toLowerCase(Locale.ROOT);
        o.logFile            = str(kv, "logFile", o.logFile);
        return o;
    }

    /**
     * 把 "a=1,b=2" 解析成 map（供 JQuickAgentBridge 默认实现用）
     */
    public static Map<String, String> parseKv(String raw) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        if (raw == null || raw.trim().isEmpty()) return m;
        for (String part : raw.split(",")) {
            int i = part.indexOf('=');
            if (i > 0) m.put(part.substring(0, i).trim(), part.substring(i + 1).trim());
        }
        return Collections.unmodifiableMap(m);
    }

    private static String str(Map<String, String> kv, String key, String def) {
        String v = kv.get(key);
        return v == null || v.isEmpty() ? def : v;
    }
    private static boolean bool(Map<String, String> kv, String key, boolean def) {
        String v = kv.get(key);
        return v == null ? def : Boolean.parseBoolean(v);
    }
    private static long longOf(Map<String, String> kv, String key, long def) {
        try { return Long.parseLong(str(kv, key, String.valueOf(def))); }
        catch (NumberFormatException e) { return def; }
    }
    private static Integer intOrNull(Map<String, String> kv, String key) {
        try { return Integer.valueOf(kv.get(key)); }
        catch (Exception e) { return null; }
    }
    private static String[] csv(String s) {
        if (s == null || s.trim().isEmpty()) return new String[0];
        String[] parts = s.split(",");
        String[] out = new String[parts.length];
        for (int i = 0; i < parts.length; i++) out[i] = parts[i].trim();
        return out;
    }
    private static ExpirePolicy parsePolicy(String s) {
        try { return ExpirePolicy.valueOf(s.trim().toUpperCase()); }
        catch (Exception e) { return ExpirePolicy.DENY; } // 非法值按最严格处理
    }
}
