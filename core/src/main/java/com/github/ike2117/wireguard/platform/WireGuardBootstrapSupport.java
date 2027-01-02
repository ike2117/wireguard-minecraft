package com.github.ike2117.wireguard.platform;

import com.github.ike2117.wireguard.WireProxyManager;

/**
 * Shared lifecycle facade used by all Minecraft platform adapters (Fabric, Forge, NeoForge,
 * Bukkit/Spigot/Paper/Folia) so platform glue remains minimal and version-independent.
 */
public final class WireGuardBootstrapSupport {
    private final WireProxyManager manager;

    public WireGuardBootstrapSupport(WireGuardPlatform platform) {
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
}
