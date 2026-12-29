package com.github.ike2117.wireguard.platform;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.WireProxyState;
import com.github.ike2117.wireguard.WireProxyStatus;
import java.util.Objects;

/**
 * Shared lifecycle facade used by all Minecraft platform adapters (Fabric, Forge, NeoForge,
 * Bukkit/Spigot/Paper/Folia) so platform glue remains minimal and version-independent.
 */
public final class WireGuardBootstrapSupport {
    private final WireGuardPlatform platform;
    private final WireProxyManager manager;

    public WireGuardBootstrapSupport(WireGuardPlatform platform) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = new WireProxyManager(platform);
    }

    public WireProxyManager manager() {
        return manager;
    }

    public void startFromConfig() {
        manager.start();
    }

    public void reloadFromConfig() {
        manager.reload();
    }

    public void restart() {
        manager.reload();
    }

    public void stop() {
        manager.stop();
    }

    /** Permanently stops the tunnel; later or still-queued starts are ignored. */
    public void close() {
        manager.close();
    }

    public String formatStatus() {
        WireProxyStatus s = manager.status();
        StringBuilder sb = new StringBuilder();
        sb.append("WireGuard[").append(platform.platformName()).append("]: state=").append(s.state());
        if (s.state() == WireProxyState.RUNNING) {
            sb.append(" (wireproxy process running; handshake not verified)");
        }
        if (s.pid() > 0) {
            sb.append(", pid=").append(s.pid()).append(", uptime=").append(s.uptimeSeconds()).append('s');
        }
        sb.append(", restarts=").append(s.restartCount());
        if (s.lastExitCode() != null) {
            sb.append(", lastExit=").append(s.lastExitCode());
        }
        if (s.detailMessage() != null && !s.detailMessage().isBlank()) {
            sb.append(" (").append(s.detailMessage()).append(')');
        }
        return sb.toString();
    }
}
