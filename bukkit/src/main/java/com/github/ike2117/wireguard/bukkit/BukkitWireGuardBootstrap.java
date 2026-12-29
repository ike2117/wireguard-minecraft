package com.github.ike2117.wireguard.bukkit;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Unified Bukkit / Spigot / Paper / Folia plugin bootstrap placeholder.
 * Extend JavaPlugin once paper-api/spigot-api is configured.
 *
 * <p>All WireGuard socket I/O and cryptography run strictly off the main/region
 * thread to stay Folia-compatible.
 */
public final class BukkitWireGuardBootstrap implements WireGuardPlatform {
    private static final Logger LOGGER = Logger.getLogger("wireguard-minecraft-bukkit");

    @Override
    public String platformName() {
        return "bukkit";
    }

    @Override
    public Path configDirectory() {
        return Path.of("plugins", "WireGuardMinecraft");
    }

    @Override
    public WireGuardLogger logger() {
        return new WireGuardLogger() {
            @Override
            public void info(String message) {
                LOGGER.info(message);
            }

            @Override
            public void warn(String message) {
                LOGGER.warning(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                LOGGER.log(Level.SEVERE, message, throwable);
            }
        };
    }
}
