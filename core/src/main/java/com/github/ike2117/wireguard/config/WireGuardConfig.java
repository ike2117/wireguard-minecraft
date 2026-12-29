package com.github.ike2117.wireguard.config;

import java.util.List;
import java.util.Objects;

/**
 * Immutable configuration for a userspace WireGuard client tunnel.
 */
public record WireGuardConfig(
    String privateKeyBase64,
    List<String> interfaceAddresses,
    int mtu,
    PeerConfig peer
) {
    public static final int DEFAULT_MTU = 1420;
    public static final int DEFAULT_PERSISTENT_KEEPALIVE_SECONDS = 25;

    public WireGuardConfig {
        Objects.requireNonNull(privateKeyBase64, "privateKeyBase64");
        Objects.requireNonNull(interfaceAddresses, "interfaceAddresses");
        Objects.requireNonNull(peer, "peer");
        interfaceAddresses = List.copyOf(interfaceAddresses);
        if (mtu < 576 || mtu > 65535) {
            throw new IllegalArgumentException("MTU must be between 576 and 65535, got: " + mtu);
        }
    }

    public record PeerConfig(
        String publicKeyBase64,
        String presharedKeyBase64,
        String endpoint,
        List<String> allowedIps,
        int persistentKeepaliveSeconds
    ) {
        public PeerConfig {
            Objects.requireNonNull(publicKeyBase64, "publicKeyBase64");
            Objects.requireNonNull(endpoint, "endpoint");
            Objects.requireNonNull(allowedIps, "allowedIps");
            allowedIps = List.copyOf(allowedIps);
            if (persistentKeepaliveSeconds < 0) {
                throw new IllegalArgumentException("persistentKeepaliveSeconds cannot be negative");
            }
        }
    }
}
