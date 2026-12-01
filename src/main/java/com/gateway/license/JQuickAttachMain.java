package com.gateway.license;

import java.lang.reflect.Method;

/**
 * 通过 Attach API 在目标 JVM 中动态加载 jquick-agent。
 * 反射调用 VirtualMachine，避免绑定 JDK8 的 tools.jar 或 JDK9+ 的 jdk.attach 模块。
 */
public final class JQuickAttachMain {

    private JQuickAttachMain() {}

    public static void main(String[] args) {
        if (args.length < 2) {
            usage();
            return;
        }
        String agentJar = args[0];
        String pid = args[1];
        StringBuilder agentArgs = new StringBuilder();
        for (int i = 2; i < args.length; i++) {
            if (agentArgs.length() > 0) agentArgs.append(',');
            agentArgs.append(args[i]);
        }
        try {
            attach(agentJar, pid, agentArgs.toString());
            System.out.println("[JQuickAttachMain] attached agent=" + agentJar + " pid=" + pid);
        } catch (Exception e) {
            System.err.println("[JQuickAttachMain] FAILED: " + e.getMessage());
            e.printStackTrace(System.err);
            System.exit(1);
        }
    }

    /**
     * 把 agent jar 动态挂载到指定 JVM 进程
     */
    public static void attach(String agentJar, String pid, String agentArgs) throws Exception {
        Class<?> vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
        Object vm = vmClass.getMethod("attach", String.class).invoke(null, pid);
        try {
            Method loadAgent = vmClass.getMethod("loadAgent", String.class, String.class);
            loadAgent.invoke(vm, agentJar, agentArgs == null ? "" : agentArgs);
        } finally {
            vmClass.getMethod("detach").invoke(vm);
        }
    }

    private static void usage() {
        System.out.println(
                "Usage:\n" +
                "  java -cp <jquick-agent.jar>:jquick-license.jar \\\n" +
                "       com.gateway.license.JQuickAttachMain \\\n" +
                "       <agent-jar-path> <pid> [k=v,...]\n\n" +
                "Example:\n" +
                "  java -cp /opt/jquick/jquick-agent.jar:/opt/jquick/jquick-license.jar \\\n" +
                "       com.gateway.license.JQuickAttachMain \\\n" +
                "       /opt/jquick/jquick-agent.jar 12345 \\\n" +
                "       license=/etc/jquick/license.lic,expirePolicy=ALERT");
    }
}
