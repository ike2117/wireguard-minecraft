package com.github.ike2117.wireguard;

import java.nio.file.Path;

/**
 * Immutable status snapshot of the managed {@code wireproxy} subprocess.
 */
public record WireProxyStatus(
    WireProxyState state,
    long pid,
    int restartCount,
    long uptimeSeconds,
    Path binaryPath,
    Path configPath,
    Integer lastExitCode,
    String detailMessage
) {}
