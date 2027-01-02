package com.github.ike2117.wireguard;

import java.nio.file.Path;

/**
 * Immutable status snapshot of the managed {@code wireproxy} subprocess.
 * {@code publicKey} is the WireGuard public key of this host, or {@code null} if it is unknown.
 */
public record WireProxyStatus(
    WireProxyState state,
    long pid,
    int restartCount,
    long uptimeSeconds,
    Path binaryPath,
    Path configPath,
    String publicKey,
    Integer lastExitCode,
    String detailMessage
) {}
