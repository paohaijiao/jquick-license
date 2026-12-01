package com.gateway.license;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.Map;

/**
 * 屏蔽 jquick-agent 内核 API 差异的适配层。
 * 内核调用集中在此，接入不同版本时只需调整本类。
 */
public final class JQuickAgentBridge {

    private static volatile Instrumentation instrumentation;

    private JQuickAgentBridge() {}

    /**
     * 绑定 javaagent 提供的 Instrumentation，SPI 插件路径下由内核注入
     */
    public static void attach(Instrumentation inst) {
        instrumentation = inst;
    }

    /**
     * 插件运行环境，屏蔽内核环境对象的差异。
     */
    public interface Env {
        /**
         * -javaagent 参数原始字符串（如 "license=...,ntp=true"）
         */
        String rawArguments();
        /**
         * 解析好的 key=value
         */
        Map<String, String> arguments();
        /**
         * 写入插件日志。
         */
        void log(String level, String message, Throwable t);
    }

    /**
     * 运行期闸门的注册入口。
     */
    public interface GateRegistrar {
        void register(JQuickRuntimeVerificationGate gate);
    }

    /**
     * 字节码增强的注册入口。
     */
    public interface TransformerRegistrar {
        void register(JQuickIntegrityTransformer transformer);
    }

    /**
     * 类加载黑名单的注册入口。
     */
    public interface BlacklistRegistrar {
        void deny(String classNamePrefix);
    }

    /**
     * 把内核传入的环境对象包装成 Env。
     */
    public static Env wrapEnvironment(final Object realEnv) {
        return new Env() {
            public String rawArguments() {
                return System.getProperty("jquick.protect.args", "");
            }
            public Map<String, String> arguments() {
                return JQuickProtectOptions.parseKv(rawArguments());
            }
            public void log(String level, String message, Throwable t) {
                JQuickProtectLogger.log(level, message, t);
            }
        };
    }

    /**
     * 注册运行期闸门。
     */
    public static void registerGate(Object realEnv, JQuickRuntimeVerificationGate gate) {
        JQuickProtectLogger.log("INFO", "register JQuickRuntimeVerificationGate via JQuickAgentBridge ", null);
        GateHolder.set(gate);
    }

    /**
     * 注册字节码增强 transformer。
     */
    public static void registerTransformer(Object realEnv, JQuickIntegrityTransformer transformer) {
        JQuickProtectLogger.log("INFO", "register JQuickIntegrityTransformer via JQuickAgentBridge ", null);
        if (instrumentation != null) {
            instrumentation.addTransformer(transformer);
        }
    }

    /**
     * 注册类加载黑名单，拦截常见反编译与调试工具。
     */
    public static void registerClassloadBlacklist(Object realEnv) {
        final String[] denyPrefixes = {
            "com.sun.tools.javap",        // javap
            "org.objectweb.asm.util.Textifier",
            "jd.gui", "org.jd.gui",       // JD-GUI
            "cfr.", "org.benf.cfr",       // CFR
            "org.jetbrains.java.decompiler" // FernFlower
        };
        if (instrumentation == null) return;
        instrumentation.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                                    ProtectionDomain pd, byte[] classfileBuffer) {
                if (className == null) return null;
                String dot = className.replace('/', '.');
                for (String p : denyPrefixes) {
                    if (dot.startsWith(p)) {
                        throw new JQuickLicenseEnforcementException("classload denied: " + dot);
                    }
                }
                return null;
            }
        });
    }

    /**
     * 供字节码钩子访问当前闸门。
     */
    public static final class GateHolder {
        private static volatile JQuickRuntimeVerificationGate gate;
        static void set(JQuickRuntimeVerificationGate g) { gate = g; }
        public static JQuickRuntimeVerificationGate get() { return gate; }
    }
}
