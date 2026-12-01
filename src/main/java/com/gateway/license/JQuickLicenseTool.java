package com.gateway.license;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.KeyFactory;
import java.util.Base64;
import java.util.UUID;

/**
 * License 签发工具，仅在签发机运行。
 * 私钥不得随插件一起发布。
 */
public final class JQuickLicenseTool {

    private JQuickLicenseTool() {}

    public static void main(String[] args) {
        try {
            if (args.length == 0) { usage(); return; }
            String cmd = args[0];
            if ("genkeypair".equals(cmd)) {
                genKeypair(opt(args, "--out", "./keys"));
            } else if ("issue".equals(cmd)) {
                issue(args);
            } else {
                usage();
            }
        } catch (Exception e) {
            System.err.println("[JQuickLicenseTool] FAILED: " + e.getMessage());
            e.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void genKeypair(String outDir) throws Exception {
        File dir = new File(outDir);
        if (!dir.exists()) dir.mkdirs();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048); // 生产建议 3072/4096
        KeyPair kp = kpg.generateKeyPair();
        write(new File(dir, "private.der"), kp.getPrivate().getEncoded());
        write(new File(dir, "public.der"), kp.getPublic().getEncoded());
        String b64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()); // 粘贴进 resources/public.key
        write(new File(dir, "public.key"), b64.getBytes(Charset.forName("UTF-8")));
        System.out.println("generated: " + new File(dir, "private.der") + " (KEEP OFFLINE!)");
        System.out.println("generated: " + new File(dir, "public.key") + " (embed into plugin jar)");
    }

    private static void issue(String[] args) throws Exception {
        JQuickLicense lic = new JQuickLicense();
        lic.licenseId          = opt(args, "--id", "LIC-" + UUID.randomUUID().toString().toUpperCase());
        lic.subject            = required(args, "--subject");
        lic.machineFingerprint = required(args, "--fingerprint");
        String alts = opt(args, "--fingerprint-alts", "");
        lic.fingerprintAlts    = alts.isEmpty() ? new String[0] : alts.split(",");
        lic.issuedAt           = System.currentTimeMillis();
        lic.notBefore          = parseDate(opt(args, "--not-before", ""));
        lic.notAfter           = parseDate(required(args, "--not-after"));
        lic.gracePeriodHours   = Integer.parseInt(opt(args, "--grace-hours", "0"));
        lic.modules            = csv(opt(args, "--modules", ""));
        lic.maxConcurrency     = Integer.parseInt(opt(args, "--max-concurrency", String.valueOf(Integer.MAX_VALUE)));
        lic.versionWhitelist   = csv(opt(args, "--versions", ""));
        lic.nonce              = UUID.randomUUID().toString();

        byte[] privDer = Files.readAllBytes(new File(required(args, "--private")).toPath());
        PrivateKey priv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(privDer));

        byte[] canonical = JQuickLicenseCodec.canonicalBytes(lic);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(priv);
        signer.update(canonical);
        byte[] signature = signer.sign();

        String out = JQuickLicenseCodec.assemble(lic, signature);
        File outFile = new File(opt(args, "--out", "license.lic"));
        write(outFile, out.getBytes(Charset.forName("UTF-8")));
        System.out.println("issued license: " + outFile.getAbsolutePath());
        System.out.println(lic);
    }

    private static long parseDate(String s) {
        if (s == null || s.trim().isEmpty()) return 0L;
        return java.time.Instant.parse(s).toEpochMilli(); // ISO-8601 Instant
    }

    private static String[] csv(String s) {
        return (s == null || s.trim().isEmpty()) ? new String[0] : s.split(",");
    }
    private static String opt(String[] args, String key, String def) {
        for (int i = 0; i + 1 < args.length; i++) if (key.equals(args[i])) return args[i + 1];
        return def;
    }
    private static String required(String[] args, String key) {
        String v = opt(args, key, null);
        if (v == null) throw new IllegalArgumentException("missing required option " + key);
        return v;
    }
    private static void write(File f, byte[] data) throws Exception {
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        FileOutputStream out = new FileOutputStream(f);
        try { out.write(data); } finally { out.close(); }
    }
    private static void usage() {
        System.out.println(
            "Usage:\n" +
            "  JQuickLicenseTool genkeypair --out /secure/keys\n" +
            "  JQuickLicenseTool issue --private /secure/keys/private.der \\\n" +
            "      --subject <name> --fingerprint <64hex> \\\n" +
            "      [--fingerprint-alts <hex1,hex2>] \\\n" +
            "      --not-before 2026-12-01T00:00:00Z --not-after 2027-12-01T00:00:00Z \\\n" +
            "      [--grace-hours 72] [--modules gateway,proxy] [--max-concurrency 200] \\\n" +
            "      [--versions 1.2.*,1.3.*] --out license.lic");
    }
}
