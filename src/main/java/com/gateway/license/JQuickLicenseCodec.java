package com.gateway.license;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * License 编解码与 RSA 验签。
 * 文件为 UTF-8 文本，三行依次为魔数、canonical JSON 的 Base64、签名的 Base64。
 * 验签先于字段解析，公钥仅用于验签。
 */
public final class JQuickLicenseCodec {

    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final String MAGIC = "JQLIC1";

    private JQuickLicenseCodec() {}

    /**
     * 加载内置公钥（DER SubjectPublicKeyInfo 的 Base64 文本）
     */
    public static PublicKey loadPublicKey(String base64Der) throws Exception {
        byte[] der = Base64.getDecoder().decode(base64Der.replaceAll("\\s", ""));
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    /**
     * 验签并解码（agent 侧唯一入口）
     */
    public static JQuickLicense verifyAndDecode(byte[] raw, PublicKey publicKey) throws Exception {
        String text = new String(raw, UTF8).trim();
        String[] lines = text.split("\\r?\\n");
        if (lines.length < 3 || !MAGIC.equals(lines[0].trim())) {
            throw new JQuickLicenseEnforcementException("license format invalid (magic mismatch)");
        }
        String jsonB64 = lines[1].trim();
        String sigB64  = lines[2].trim();

        byte[] jsonBytes;
        byte[] sigBytes;
        try {
            jsonBytes = Base64.getDecoder().decode(jsonB64);
            sigBytes  = Base64.getDecoder().decode(sigB64);
        } catch (IllegalArgumentException e) {
            throw new JQuickLicenseEnforcementException("license base64 invalid", e);
        }

        Signature verifier = Signature.getInstance("SHA256withRSA"); // 先验签，后解析
        verifier.initVerify(publicKey);
        verifier.update(jsonBytes);
        if (!verifier.verify(sigBytes)) {
            throw new JQuickLicenseEnforcementException("license signature verification FAILED");
        }

        Map<String, Object> obj = Json.parse(new String(jsonBytes, UTF8));
        return fromMap(obj);
    }

    /**
     * 运行期对已缓存的 license 重验签（bytes 由 init 阶段保留）
     */
    public static void verifySignature(byte[] raw, PublicKey publicKey) throws Exception {
        verifyAndDecode(raw, publicKey); // 复用完整校验；热路径开销可接受（节流后每分钟一次）
    }

    /**
     * 读取 License 文件中的签名 Base64，供字节码密钥派生使用
     */
    public static String readSignatureBase64(byte[] raw) throws Exception {
        String text = new String(raw, UTF8).trim();
        String[] lines = text.split("\\r?\\n");
        if (lines.length < 3 || !MAGIC.equals(lines[0].trim())) {
            throw new JQuickLicenseEnforcementException("license format invalid (magic mismatch)");
        }
        return lines[2].trim();
    }

    // ---------- 序列化（签发工具与 agent 共用 canonical 规则） ----------

    /**
     * 生成 canonical JSON 字节（字段字典序、无空白），供签名/验签双方共用
     */
    public static byte[] canonicalBytes(JQuickLicense lic) {
        Map<String, Object> m = toMap(lic);
        return Json.stringify(m).getBytes(UTF8);
    }

    /**
     * 签发：拼装文件文本（私钥签名，见 JQuickLicenseTool）
     */
    public static String assemble(JQuickLicense lic, byte[] signature) {
        String jsonB64 = Base64.getEncoder().encodeToString(canonicalBytes(lic));
        String sigB64  = Base64.getEncoder().encodeToString(signature);
        return MAGIC + "\n" + jsonB64 + "\n" + sigB64 + "\n";
    }

    private static Map<String, Object> toMap(JQuickLicense l) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("licenseId", l.licenseId);
        m.put("subject", l.subject);
        m.put("machineFingerprint", l.machineFingerprint);
        m.put("fingerprintAlts", l.fingerprintAlts);
        m.put("issuedAt", l.issuedAt);
        m.put("notBefore", l.notBefore);
        m.put("notAfter", l.notAfter);
        m.put("gracePeriodHours", l.gracePeriodHours);
        m.put("modules", l.modules);
        m.put("maxConcurrency", l.maxConcurrency);
        m.put("versionWhitelist", l.versionWhitelist);
        m.put("features", l.features);
        m.put("nonce", l.nonce);
        return m;
    }

    private static JQuickLicense fromMap(Map<String, Object> m) {
        JQuickLicense l = new JQuickLicense();
        l.licenseId          = Json.str(m.get("licenseId"));
        l.subject            = Json.str(m.get("subject"));
        l.machineFingerprint = Json.str(m.get("machineFingerprint"));
        l.fingerprintAlts    = Json.strArray(m.get("fingerprintAlts"));
        l.issuedAt           = Json.longOf(m.get("issuedAt"));
        l.notBefore          = Json.longOf(m.get("notBefore"));
        l.notAfter           = Json.longOf(m.get("notAfter"));
        l.gracePeriodHours   = (int) Json.longOf(m.get("gracePeriodHours"));
        l.modules            = Json.strArray(m.get("modules"));
        l.maxConcurrency     = (int) Json.longOf(m.get("maxConcurrency"));
        l.versionWhitelist   = Json.strArray(m.get("versionWhitelist"));
        l.nonce              = Json.str(m.get("nonce"));
        Object feats = m.get("features");
        if (feats instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) feats).entrySet()) {
                l.features.put(String.valueOf(e.getKey()), Json.str(e.getValue()));
            }
        }
        if (l.machineFingerprint == null || l.machineFingerprint.isEmpty() // 必需字段校验
                || l.notAfter <= 0 || l.licenseId == null) {
            throw new JQuickLicenseEnforcementException("license required fields missing");
        }
        return l;
    }

    /**
     * 极简 canonical JSON（只支持本数据结构用到的类型，避免引入 jackson 依赖）
     */
    public static final class Json {
        private Json() {}

        @SuppressWarnings("unchecked")
        public static Map<String, Object> parse(String s) {
            Parser p = new Parser(s);
            Object v = p.value();
            if (!(v instanceof Map)) throw new JQuickLicenseEnforcementException("license root must be object");
            return (Map<String, Object>) v;
        }

        public static String stringify(Map<String, Object> m) {
            TreeMap<String, Object> sorted = new TreeMap<String, Object>(m);
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                quote(sb, e.getKey());
                sb.append(':');
                writeValue(sb, e.getValue());
            }
            return sb.append('}').toString();
        }

        public static String str(Object o) { return o == null ? null : String.valueOf(o); }
        public static long longOf(Object o) {
            if (o == null) return 0L;
            try { return Long.parseLong(String.valueOf(o)); } catch (NumberFormatException e) { return 0L; }
        }
        public static String[] strArray(Object o) {
            if (!(o instanceof List)) return new String[0];
            List<?> list = (List<?>) o;
            String[] out = new String[list.size()];
            for (int i = 0; i < list.size(); i++) out[i] = String.valueOf(list.get(i));
            return out;
        }

        private static void writeValue(StringBuilder sb, Object o) {
            if (o == null) { sb.append("null"); return; }
            if (o instanceof String) { quote(sb, (String) o); return; }
            if (o instanceof Number || o instanceof Boolean) { sb.append(o); return; }
            if (o instanceof Map) { sb.append(stringify((Map<String, Object>) o)); return; }
            if (o.getClass().isArray()) {
                Object[] arr = (Object[]) o;
                sb.append('[');
                for (int i = 0; i < arr.length; i++) {
                    if (i > 0) sb.append(',');
                    writeValue(sb, arr[i]);
                }
                sb.append(']');
                return;
            }
            if (o instanceof List) {
                List<?> l = (List<?>) o;
                sb.append('[');
                for (int i = 0; i < l.size(); i++) {
                    if (i > 0) sb.append(',');
                    writeValue(sb, l.get(i));
                }
                sb.append(']');
                return;
            }
            sb.append("null");
        }

        private static void quote(StringBuilder sb, String s) {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '"' || c == '\\') { sb.append('\\').append(c); }
                else if (c == '\n') sb.append("\\n");
                else if (c == '\r') sb.append("\\r");
                else if (c == '\t') sb.append("\\t");
                else sb.append(c);
            }
            sb.append('"');
        }

        /**
         * 手写解析器：支持 object/array/string/number/bool/null，足够本结构使用
         */
        private static final class Parser {
            private final String s; private int i;
            Parser(String s) { this.s = s; }
            Object value() {
                skipWs();
                if (i >= s.length()) throw err("eof");
                char c = s.charAt(i);
                if (c == '{') return object();
                if (c == '[') return array();
                if (c == '"') return string();
                if (c == 't') { expect("true"); return Boolean.TRUE; }
                if (c == 'f') { expect("false"); return Boolean.FALSE; }
                if (c == 'n') { expect("null"); return null; }
                return number();
            }
            private Map<String, Object> object() {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                i++; skipWs();
                if (s.charAt(i) == '}') { i++; return m; }
                while (true) {
                    skipWs(); String k = string(); skipWs();
                    if (s.charAt(i) != ':') throw err("expected :");
                    i++; Object v = value(); m.put(k, v); skipWs();
                    char c = s.charAt(i++);
                    if (c == '}') break;
                    if (c != ',') throw err("expected , or }");
                }
                return m;
            }
            private List<Object> array() {
                List<Object> l = new ArrayList<Object>();
                i++; skipWs();
                if (s.charAt(i) == ']') { i++; return l; }
                while (true) {
                    l.add(value()); skipWs();
                    char c = s.charAt(i++);
                    if (c == ']') break;
                    if (c != ',') throw err("expected , or ]");
                }
                return l;
            }
            private String string() {
                if (s.charAt(i) != '"') throw err("expected string");
                i++; StringBuilder sb = new StringBuilder();
                while (i < s.length()) {
                    char c = s.charAt(i++);
                    if (c == '"') return sb.toString();
                    if (c == '\\') {
                        char e = s.charAt(i++);
                        if (e == 'n') sb.append('\n');
                        else if (e == 'r') sb.append('\r');
                        else if (e == 't') sb.append('\t');
                        else sb.append(e);
                    } else sb.append(c);
                }
                throw err("unterminated string");
            }
            private Object number() {
                int start = i;
                while (i < s.length() && (Character.isDigit(s.charAt(i)) || s.charAt(i) == '-' || s.charAt(i) == '.')) i++;
                String num = s.substring(start, i);
                try {
                    if (num.contains(".")) return Double.parseDouble(num);
                    return Long.parseLong(num);
                } catch (NumberFormatException e) { throw err("bad number " + num); }
            }
            private void expect(String literal) {
                if (!s.regionMatches(i, literal, 0, literal.length())) throw err("expected " + literal);
                i += literal.length();
            }
            private void skipWs() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
            private RuntimeException err(String msg) { return new JQuickLicenseEnforcementException("json parse: " + msg + " @ " + i); }
        }
    }
}
