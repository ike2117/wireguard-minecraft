package com.github.ike2117.wireguard.fabric;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Fabric dedicated server bootstrap placeholder.
 * Wire into DedicatedServerModInitializer once Fabric Loom is configured.
 */
public final class FabricWireGuardBootstrap implements WireGuardPlatform {
    private static final Logger LOGGER = Logger.getLogger("wireguard-minecraft-fabric");

    @Override
    public String platformName() {
        return "fabric";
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
