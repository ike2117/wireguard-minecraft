package com.github.ike2117.wireguard;

/**
 * Lifecycle state of a userspace WireGuard tunnel.
 */
public enum WireGuardTunnelState {
    STOPPED,
    STARTING,
    HANDSHAKING,
    CONNECTED,
    STOPPING,
    FAILED
}
