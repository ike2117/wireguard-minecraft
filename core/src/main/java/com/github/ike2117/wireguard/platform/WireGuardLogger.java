package com.github.ike2117.wireguard.platform;

/**
 * Minimal platform-agnostic logger abstraction.
 */
public interface WireGuardLogger {
    void info(String message);

    void warn(String message);

    void error(String message, Throwable throwable);
}
