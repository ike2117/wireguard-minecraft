package com.github.ike2117.wireguard.platform;

import com.github.ike2117.wireguard.WireGuardClient;
import com.github.ike2117.wireguard.WireGuardTunnelStats;
import com.github.ike2117.wireguard.config.WireGuardConfig;
import com.github.ike2117.wireguard.config.WireGuardConfigLoader;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Shared lifecycle controller used by all Minecraft platform adapters (Fabric, Forge, NeoForge,
 * Bukkit/Spigot/Paper/Folia) so platform glue remains minimal and version-independent.
 */
public final class WireGuardBootstrapSupport {
    private final WireGuardPlatform platform;
    private final WireGuardClient client;
    private final AtomicBoolean shutdownHookRegistered = new AtomicBoolean(false);

    public WireGuardBootstrapSupport(WireGuardPlatform platform) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.client = new WireGuardClient(platform);
    }

    public WireGuardClient client() {
        return client;
    }

    /**
     * Loads {@code wireguard.conf} from the platform config directory and starts the tunnel
     * if {@code AutoStart} is enabled. Registers a JVM shutdown hook for guaranteed key zeroization.
     */
    public synchronized void startFromConfig() {
        registerShutdownHookOnce();
        Optional<WireGuardConfig> loaded = WireGuardConfigLoader.loadOrCreateExample(
            platform.configDirectory(),
            platform.logger()
        );
        if (loaded.isEmpty()) {
            return;
        }
        WireGuardConfig config = loaded.get();
        if (!config.minecraft().autoStart()) {
            platform.logger().info("WireGuard AutoStart is disabled in wireguard.conf; tunnel not started.");
            return;
        }
        try {
            client.start(config);
        } catch (RuntimeException e) {
            platform.logger().error("WireGuard tunnel failed to start", e);
        }
    }

    /**
     * Stops the active tunnel (if any) and reloads {@code wireguard.conf}. Safe to invoke off the server thread.
     */
    public synchronized void reloadFromConfig() {
        client.stop();
        startFromConfig();
    }

    /**
     * Stops the active tunnel cleanly and zeroizes all cryptographic keys.
     */
    public synchronized void stop() {
        client.stop();
    }

    public String formatStatus() {
        WireGuardTunnelStats s = client.stats();
        return "WireGuard[" + platform.platformName() + "]: state=" + s.state()
            + ", localPort=" + s.localUdpPort()
            + ", peer=" + s.peerEndpoint()
            + ", handshakes=" + s.handshakesCompleted()
            + ", tx=" + s.packetsSent() + "pkts/" + s.bytesSent() + "B"
            + ", rx=" + s.packetsReceived() + "pkts/" + s.bytesReceived() + "B";
    }

    private void registerShutdownHookOnce() {
        if (shutdownHookRegistered.compareAndSet(false, true)) {
            Thread hook = new Thread(this::stop, "wireguard-shutdown-" + platform.platformName());
            try {
                Runtime.getRuntime().addShutdownHook(hook);
            } catch (IllegalStateException ignored) {
                // JVM is already shutting down.
            }
        }
    }
}
