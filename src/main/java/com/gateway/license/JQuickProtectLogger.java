package com.gateway.license;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.text.SimpleDateFormat;
import java.util.Date;

/**
 * 与业务日志隔离的插件日志输出。
 */
public final class JQuickProtectLogger {
    private static volatile String logFile = System.getProperty("user.home") + "/.jquick-hub/protect.log";

    private JQuickProtectLogger() {}

    public static void configure(String file) {
        if (file != null && !file.trim().isEmpty()) logFile = file;
    }

    public static void log(String level, String message, Throwable t) {
        String line = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS").format(new Date())
                + " [" + level + "] [jquick-license] " + message;
        if (t != null) {
            StringWriter sw = new StringWriter();
            t.printStackTrace(new PrintWriter(sw));
            line += System.lineSeparator() + sw.toString();
        }
        System.out.println(line); // 同时输出到 stdout
        File f = new File(logFile);
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(f, true);
            out.write((line + System.lineSeparator()).getBytes("UTF-8"));
        } catch (IOException ignored) {
            // 日志失败不影响保护逻辑
        } finally {
            if (out != null) try { out.close(); } catch (IOException ignored) {}
        }
    }

    public static void info(String msg) { log("INFO", msg, null); }
    public static void warn(String msg) { log("WARN", msg, null); }
    public static void error(String msg, Throwable t) { log("ERROR", msg, t); }
}
