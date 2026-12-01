package com.gateway.license;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 对 javapackager 生成的 jquick-hub GUI bundle 做加密并接入 javaagent。
 */
public final class JQuickGuiEncryptTool {

    private JQuickGuiEncryptTool() {}

    public static void main(String[] args) {
        try {
            run(args);
        } catch (Throwable t) {
            System.err.println("[jquick-license] gui encrypt failed: " + t.getMessage());
            t.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        Map<String, String> opt = JQuickClassEncryptTool.parseOptions(args, 0);
        Path bundle = Paths.get(require(opt, "bundle"));
        Path license = Paths.get(require(opt, "license"));
        Path agentJar = Paths.get(require(opt, "agentJar"));
        String fingerprint = opt.get("fingerprint");            // 不传则首次运行绑定
        String publicKeyPath = require(opt, "publicKey");
        String packages = require(opt, "packages");
        String appJarName = opt.containsKey("appJar") ? opt.get("appJar") : "jquick-hub-gui.jar";
        int minFactors = opt.containsKey("minFactors")
                ? Integer.parseInt(opt.get("minFactors")) : 1;

        PublicKey publicKey = JQuickLicenseCodec.loadPublicKey(
                new String(Files.readAllBytes(Paths.get(publicKeyPath)), StandardCharsets.UTF_8).trim());
        byte[] licenseRaw = Files.readAllBytes(license);
        JQuickLicenseCodec.verifyAndDecode(licenseRaw, publicKey);
        String signature = JQuickLicenseCodec.readSignatureBase64(licenseRaw);

        Path appDir = bundle.resolve("app");
        Path appJar = appDir.resolve(appJarName);
        Path backup = appDir.resolve(appJarName + ".plain");
        Path encrypted = appDir.resolve(appJarName + ".enc");
        Files.copy(appJar, backup, StandardCopyOption.REPLACE_EXISTING);
        JQuickClassEncryptTool.encryptJar(appJar, encrypted, signature, fingerprint,
                JQuickClassEncryptTool.csv(packages), new String[0]);
        Files.move(encrypted, appJar, StandardCopyOption.REPLACE_EXISTING);

        Files.copy(agentJar, bundle.resolve("jquick-license.jar"), StandardCopyOption.REPLACE_EXISTING);

        String cfgName = appJarName.endsWith(".jar")
                ? appJarName.substring(0, appJarName.length() - 4) + ".cfg" : appJarName + ".cfg";
        Path cfg = appDir.resolve(cfgName);
        String agentPath = opt.containsKey("agentPath") ? opt.get("agentPath") : "$APPDIR\\jquick-license.jar";
        String activationFile = opt.containsKey("activationFile") ? opt.get("activationFile") : "./activation.dat";
        String fingerprintSource = opt.containsKey("fingerprintSource") ? opt.get("fingerprintSource") : "full";
        patchCfg(cfg, agentPath, license.toAbsolutePath().toString(), publicKeyPath,
                minFactors, packages, activationFile, fingerprintSource);

        System.out.println("[jquick-license] cipher format: "
                + (fingerprint == null || fingerprint.isEmpty() ? "V2 (bind at first run)" : "V1 (fingerprint bound)"));
        System.out.println("[jquick-license] GUI bundle encrypted: " + bundle.toAbsolutePath());
        System.out.println("[jquick-license] plain jar backup: " + backup.toAbsolutePath());
        System.out.println("[jquick-license] repackage the SFX exe from this bundle before distribution");
    }

    private static void patchCfg(Path cfg, String agentPath, String licensePath, String publicKeyPath,
                                 int minFactors, String packages, String activationFile,
                                 String fingerprintSource) throws Exception {
        List<String> lines = new ArrayList<String>();
        for (String line : Files.readAllLines(cfg, StandardCharsets.UTF_8)) lines.add(line);

        String agentLine = "-javaagent:" + agentPath + "=license=" + licensePath
                + ",publicKey=" + publicKeyPath + ",minFactors=" + minFactors
                + ",activationFile=" + activationFile + ",fingerprintSource=" + fingerprintSource;
        String propLine = "-Djquick.protect.protectedPackages=" + packages;

        List<String> out = new ArrayList<String>();
        boolean patched = false;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.startsWith("-javaagent=") || line.startsWith("-Djquick.protect.")) continue;
            out.add(line);
            if ("[JVMOptions]".equals(line.trim()) && !patched) {
                out.add(agentLine);
                out.add(propLine);
                patched = true;
            }
        }
        if (!patched) throw new JQuickLicenseEnforcementException("JVMOptions section not found in " + cfg);
        Files.write(cfg, out, StandardCharsets.UTF_8);
    }

    private static String require(Map<String, String> opt, String key) {
        String v = opt.get(key);
        if (v == null || v.isEmpty()) throw new IllegalArgumentException("--" + key + " is required");
        return v;
    }
}
