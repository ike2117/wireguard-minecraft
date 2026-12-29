package com.github.ike2117.wireguard.platform;

import java.nio.file.Path;

/**
 * Host platform adapter implemented by each Minecraft loader/server module
 * (Fabric, Forge, NeoForge, Bukkit/Spigot/Paper/Folia).
 */
public interface WireGuardPlatform {
    /**
     * Human-readable platform identifier (e.g., "fabric", "neoforge", "bukkit").
     */
    String platformName();

    /**
     * Directory where WireGuard configuration files should be stored.
     */
    Path configDirectory();

    /**
     * Logger bridged to the host platform's logging backend.
     */
    WireGuardLogger logger();
}
