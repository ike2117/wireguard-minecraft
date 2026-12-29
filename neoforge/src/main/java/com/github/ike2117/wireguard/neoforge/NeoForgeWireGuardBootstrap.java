package com.github.ike2117.wireguard.neoforge;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * NeoForge mod bootstrap placeholder.
 * Annotate with @Mod and hook server lifecycle events once ModDevGradle is configured.
 */
public final class NeoForgeWireGuardBootstrap implements WireGuardPlatform {
    private static final Logger LOGGER = Logger.getLogger("wireguard-minecraft-neoforge");

    @Override
    public String platformName() {
        return "neoforge";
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
