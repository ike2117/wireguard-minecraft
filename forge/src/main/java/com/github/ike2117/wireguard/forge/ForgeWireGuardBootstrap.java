package com.github.ike2117.wireguard.forge;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Forge mod bootstrap placeholder.
 * Annotate with @Mod and hook server lifecycle events once ForgeGradle is configured.
 */
public final class ForgeWireGuardBootstrap implements WireGuardPlatform {
    private static final Logger LOGGER = Logger.getLogger("wireguard-minecraft-forge");

    @Override
    public String platformName() {
        return "forge";
    }

    @Override
    public Path configDirectory() {
        return Path.of("config", "wireguard-minecraft");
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
