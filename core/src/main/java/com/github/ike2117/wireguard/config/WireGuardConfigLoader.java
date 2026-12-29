package com.github.ike2117.wireguard.config;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * Resolves and loads {@code wireguard.conf} from a platform's configuration directory,
 * generating {@code wireguard.conf.example} if no live configuration exists yet.
 */
public final class WireGuardConfigLoader {
    public static final String CONFIG_FILE_NAME = "wireguard.conf";
    public static final String EXAMPLE_FILE_NAME = "wireguard.conf.example";

    private WireGuardConfigLoader() {}

    public static Optional<WireGuardConfig> loadOrCreateExample(Path configDir, WireGuardLogger logger) {
        Path configFile = configDir.resolve(CONFIG_FILE_NAME);
        if (!Files.exists(configFile)) {
            writeExampleIfMissing(configDir, logger);
            logger.warn(
                "No WireGuard configuration found at " + configFile.toAbsolutePath()
                    + ". Copy and edit " + EXAMPLE_FILE_NAME + " to " + CONFIG_FILE_NAME + " to enable the tunnel."
            );
            return Optional.empty();
        }
        try {
            WireGuardConfig config = WireGuardConfigParser.parse(configFile);
            return Optional.of(config);
        } catch (IOException | IllegalArgumentException e) {
            logger.error("Failed to load WireGuard configuration from " + configFile.toAbsolutePath(), e);
            return Optional.empty();
        }
    }

    private static void writeExampleIfMissing(Path configDir, WireGuardLogger logger) {
        Path exampleFile = configDir.resolve(EXAMPLE_FILE_NAME);
        if (Files.exists(exampleFile)) {
            return;
        }
        try {
            Files.createDirectories(configDir);
            Files.writeString(exampleFile, WireGuardConfigParser.generateExampleTemplate(), StandardCharsets.UTF_8);
            logger.info("Created example WireGuard config at " + exampleFile.toAbsolutePath());
        } catch (IOException e) {
            logger.error("Could not write example WireGuard config at " + exampleFile.toAbsolutePath(), e);
        }
    }
}
