package com.gateway.license;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.instrument.ClassFileTransformer;
import java.security.MessageDigest;
import java.security.ProtectionDomain;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 为受保护类织入校验钩子，并记录增强后字节码的 hash 基线。
 * 只修改方法体，符合 JVM retransform 的限制。
 */
public final class JQuickIntegrityTransformer implements ClassFileTransformer {

    private static final int ASM_API = Opcodes.ASM9;
    private final String[] protectedPackages;
    private final Map<String, String> baselineHashes = new ConcurrentHashMap<String, String>();

    public JQuickIntegrityTransformer(String[] protectedPackages) {
        this.protectedPackages = protectedPackages == null ? new String[0] : protectedPackages.clone();
    }

    public Map<String, String> baselineHashes() {
        return Collections.unmodifiableMap(baselineHashes);
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain pd, byte[] classfileBuffer) {
        if (className == null || !isProtected(className)) return null;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            ClassVisitor cv = new ClassVisitor(ASM_API, cw) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String desc,
                                                 String signature, String[] exceptions) {
                    MethodVisitor mv = super.visitMethod(access, name, desc, signature, exceptions);
                    if (mv == null || (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return mv;
                    if ("<init>".equals(name) || "<clinit>".equals(name)) return mv; // 避免初始化期死锁
                    return new MethodVisitor(ASM_API, mv) {
                        @Override
                        public void visitCode() {
                            super.visitCode();
                            mv.visitLdcInsn(className.replace('/', '.')); // 调用前钩子
                            mv.visitLdcInsn(name);
                            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                                    "com/gateway/license/JQuickRuntimeVerificationGate",
                                    "onMethodEnter", "(Ljava/lang/String;Ljava/lang/String;)V", false);
                        }
                    };
                }
            };
            cr.accept(cv, 0);
            byte[] out = cw.toByteArray();
            baselineHashes.put(className.replace('/', '.'), sha256Hex(out));
            return out;
        } catch (Throwable t) {
            JQuickProtectLogger.error("transform failed for " + className + ", fallback to original", t); // 放行原始字节码
            return null;
        }
    }

    /**
     * 运行期校验：当前 bytecode hash 是否等于基线
     */
    public void verifyHash(String className, byte[] currentBytes) {
        String key = className.replace('/', '.');
        String baseline = baselineHashes.get(key);
        if (baseline == null) return; // 未增强的类不校验
        String actual = sha256Hex(currentBytes);
        if (!baseline.equals(actual)) {
            throw new JQuickLicenseEnforcementException("bytecode integrity violation: " + key
                    + " baseline=" + baseline + " actual=" + actual);
        }
    }

    private boolean isProtected(String internalName) {
        String dot = internalName.replace('/', '.');
        if (dot.startsWith("com.gateway.license.")) return false; // 不增强保护组件自身
        if (dot.startsWith("java.") || dot.startsWith("javax.") || dot.startsWith("sun.")) return false;
        for (String p : protectedPackages) {
            if (!p.isEmpty() && dot.startsWith(p)) return true;
        }
        return false;
    }

    private static String sha256Hex(byte[] b) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(b);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte x : d) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) {
            throw new JQuickLicenseEnforcementException("SHA-256 unavailable", e);
        }
    }
}
