package com.gateway.license;

/**
 * 授权校验失败时抛出的受控异常。
 */
public final class JQuickLicenseEnforcementException extends RuntimeException {
    public JQuickLicenseEnforcementException(String message) { super(message); }
    public JQuickLicenseEnforcementException(String message, Throwable cause) { super(message, cause); }
}
