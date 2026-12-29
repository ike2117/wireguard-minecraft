package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.config.WireGuardConfig;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Coordinates the lifecycle of the userspace WireGuard client tunnel.
 *
 * <p>Protocol implementation (Noise_IKpsk2 handshake, X25519, BLAKE2s,
 * ChaCha20-Poly1305, UDP transport, and virtual stream/packet bridging)
 * will be wired into {@link #start(WireGuardConfig)} and {@link #stop()}.
 */
public final class WireGuardClient implements AutoCloseable {
    private final WireGuardPlatform platform;
    private final AtomicReference<WireGuardTunnelState> state =
        new AtomicReference<>(WireGuardTunnelState.STOPPED);

    public WireGuardClient(WireGuardPlatform platform) {
        this.platform = Objects.requireNonNull(platform, "platform");
    }

    public WireGuardTunnelState state() {
        return state.get();
    }

    public WireGuardPlatform platform() {
        return platform;
    }

    public synchronized void start(WireGuardConfig config) {
        Objects.requireNonNull(config, "config");
        WireGuardTunnelState current = state.get();
        if (current != WireGuardTunnelState.STOPPED && current != WireGuardTunnelState.FAILED) {
            throw new IllegalStateException("Cannot start WireGuard client from state: " + current);
        }
        state.set(WireGuardTunnelState.STARTING);
        platform.logger().info(
            "Starting WireGuard client on platform '" + platform.platformName()
                + "' (endpoint=" + config.peer().endpoint() + ", mtu=" + config.mtu() + ")"
        );
        // TODO: Initialize UDP socket, Noise_IKpsk2 initiator, keepalive timer, and userspace transport bridge.
        state.set(WireGuardTunnelState.HANDSHAKING);
    }

    public synchronized void stop() {
        WireGuardTunnelState current = state.get();
        if (current == WireGuardTunnelState.STOPPED) {
            return;
        }
        state.set(WireGuardTunnelState.STOPPING);
        platform.logger().info("Stopping WireGuard client on platform '" + platform.platformName() + "'");
        // TODO: Close UDP socket, stop worker executors, and zeroize session keys.
        state.set(WireGuardTunnelState.STOPPED);
    }

    @Override
    public void close() {
        stop();
    }
}
