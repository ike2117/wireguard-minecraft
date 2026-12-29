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
    int listenPort,
    PeerConfig peer,
    MinecraftOptions minecraft
) {
    public static final int DEFAULT_MTU = 1420;
    public static final int DEFAULT_LISTEN_PORT = 0;
    public static final int DEFAULT_PERSISTENT_KEEPALIVE_SECONDS = 25;

    public WireGuardConfig {
        Objects.requireNonNull(privateKeyBase64, "privateKeyBase64");
        Objects.requireNonNull(interfaceAddresses, "interfaceAddresses");
        Objects.requireNonNull(peer, "peer");
        interfaceAddresses = List.copyOf(interfaceAddresses);
        if (mtu < 576 || mtu > 65535) {
            throw new IllegalArgumentException("MTU must be between 576 and 65535, got: " + mtu);
        }
        if (listenPort < 0 || listenPort > 65535) {
            throw new IllegalArgumentException("listenPort must be between 0 and 65535, got: " + listenPort);
        }
        if (minecraft == null) {
            minecraft = MinecraftOptions.DEFAULT;
        }
    }

    public WireGuardConfig(
        String privateKeyBase64,
        List<String> interfaceAddresses,
        int mtu,
        PeerConfig peer
    ) {
        this(privateKeyBase64, interfaceAddresses, mtu, DEFAULT_LISTEN_PORT, peer, MinecraftOptions.DEFAULT);
    }

    public WireGuardKey privateKey() {
        return WireGuardKey.fromBase64(privateKeyBase64);
    }

    public List<CidrPrefix> parsedInterfaceAddresses() {
        return interfaceAddresses.stream().map(CidrPrefix::parse).toList();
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
            Objects.requireNonNull(allowedIps, "allowedIps");
            allowedIps = List.copyOf(allowedIps);
            if (presharedKeyBase64 != null && presharedKeyBase64.isBlank()) {
                presharedKeyBase64 = null;
            }
            if (endpoint != null && endpoint.isBlank()) {
                endpoint = null;
            }
            if (persistentKeepaliveSeconds < 0 || persistentKeepaliveSeconds > 65535) {
                throw new IllegalArgumentException(
                    "persistentKeepaliveSeconds must be between 0 and 65535, got: " + persistentKeepaliveSeconds
                );
            }
        }

        public WireGuardKey publicKey() {
            return WireGuardKey.fromBase64(publicKeyBase64);
        }

        public WireGuardKey presharedKey() {
            return presharedKeyBase64 == null ? null : WireGuardKey.fromBase64(presharedKeyBase64);
        }

        public EndpointAddress parsedEndpoint() {
            return endpoint == null ? null : EndpointAddress.parse(endpoint);
        }

        public List<CidrPrefix> parsedAllowedIps() {
            return allowedIps.stream().map(CidrPrefix::parse).toList();
        }
    }

    public record MinecraftOptions(
        boolean autoStart,
        List<ForwardRule> forwardRules
    ) {
        public static final MinecraftOptions DEFAULT = new MinecraftOptions(true, List.of());

        public MinecraftOptions {
            forwardRules = forwardRules == null ? List.of() : List.copyOf(forwardRules);
        }
    }

    /**
     * Optional forwarding rule parsed from the {@code [Minecraft]} section (e.g., {@code 25565 -> 10.0.0.1:25565}).
     */
    public record ForwardRule(int localPort, EndpointAddress remoteTarget) {
        public ForwardRule {
            Objects.requireNonNull(remoteTarget, "remoteTarget");
            if (localPort < 1 || localPort > 65535) {
                throw new IllegalArgumentException("localPort must be between 1 and 65535, got: " + localPort);
            }
        }

        public static ForwardRule parse(String spec) {
            Objects.requireNonNull(spec, "spec");
            String[] parts = spec.split("->", 2);
            if (parts.length != 2) {
                throw new IllegalArgumentException(
                    "Forward rule must be in '<localPort> -> <host>:<port>' format: " + spec
                );
            }
            int port;
            try {
                port = Integer.parseInt(parts[0].trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid local port in forward rule: " + spec, e);
            }
            return new ForwardRule(port, EndpointAddress.parse(parts[1].trim()));
        }

        @Override
        public String toString() {
            return localPort + " -> " + remoteTarget;
        }
    }
}
