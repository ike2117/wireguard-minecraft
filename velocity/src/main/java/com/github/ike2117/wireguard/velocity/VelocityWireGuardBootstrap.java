package com.github.ike2117.wireguard.velocity;

import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Velocity 3.x+ proxy plugin entrypoint.
 *
 * <p>All {@code wireproxy} subprocess operations, watchdog restarts, and log pipes execute strictly
 * on dedicated daemon threads. Metadata is provided via {@code velocity-plugin.json}.
 */
public final class VelocityWireGuardBootstrap implements WireGuardPlatform {
    static final String PLATFORM_NAME = "velocity";
    static final Path DEFAULT_CONFIG_DIR = Path.of("plugins", "wireguard-minecraft");
    private static final Logger FALLBACK_LOGGER = Logger.getLogger("wireguard-minecraft-velocity");

    private final ProxyServer proxyServer;
    private final org.slf4j.Logger slf4jLogger;
    private final Path dataDirectory;
    private final WireGuardLogger logger;

    private WireGuardBootstrapSupport support;
    private WireGuardCommandHandler commandHandler;
    private boolean commandRegistered;

    @Inject
    public VelocityWireGuardBootstrap(
            ProxyServer proxyServer,
            org.slf4j.Logger logger,
            @DataDirectory Path dataDirectory) {
        this(proxyServer, logger, dataDirectory, null, null);
    }

    VelocityWireGuardBootstrap(
            ProxyServer proxyServer,
            org.slf4j.Logger logger,
            Path dataDirectory,
            WireGuardBootstrapSupport support,
            WireGuardCommandHandler commandHandler) {
        this.proxyServer = proxyServer;
        this.slf4jLogger = logger;
        this.dataDirectory = dataDirectory != null ? dataDirectory : DEFAULT_CONFIG_DIR;
        this.logger = createLogger(this.slf4jLogger);
        this.support = support;
        this.commandHandler = commandHandler;
    }

    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        if (this.support == null) {
            this.support = new WireGuardBootstrapSupport(this);
        }
        if (this.commandHandler == null) {
            this.commandHandler = new WireGuardCommandHandler(this, this.support);
        }
        registerCommand();
        this.commandHandler.startAsync();
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        unregisterCommand();
        if (this.support != null) {
            this.support.close();
        }
        if (this.commandHandler != null) {
            this.commandHandler.close();
        }
    }

    private void registerCommand() {
        if (this.proxyServer == null) {
            this.logger.warn("ProxyServer is unavailable; skipping /wireguard command registration.");
            return;
        }
        try {
            CommandManager commandManager = this.proxyServer.getCommandManager();
            if (commandManager == null) {
                this.logger.warn("CommandManager is unavailable; skipping /wireguard command registration.");
                return;
            }
            CommandMeta meta = commandManager.metaBuilder("wireguard")
                .aliases("wg")
                .plugin(this)
                .build();
            commandManager.register(meta, new VelocityWireGuardCommand(this.commandHandler, this.logger));
            this.commandRegistered = true;
        } catch (Throwable t) {
            this.logger.error("Failed to register /wireguard command on Velocity.", t);
        }
    }

    private void unregisterCommand() {
        if (!this.commandRegistered || this.proxyServer == null) {
            return;
        }
        try {
            CommandManager commandManager = this.proxyServer.getCommandManager();
            if (commandManager != null) {
                commandManager.unregister("wireguard");
                commandManager.unregister("wg");
            }
        } catch (Throwable t) {
            this.logger.warn("Failed to unregister /wireguard command on shutdown: " + t.getClass().getSimpleName());
        } finally {
            this.commandRegistered = false;
        }
    }

    WireGuardBootstrapSupport support() {
        return this.support;
    }

    WireGuardCommandHandler commandHandler() {
        return this.commandHandler;
    }

    @Override
    public String platformName() {
        return PLATFORM_NAME;
    }

    @Override
    public Path configDirectory() {
        return this.dataDirectory;
    }

    @Override
    public WireGuardLogger logger() {
        return this.logger;
    }

    static WireGuardLogger createLogger(org.slf4j.Logger slf4j) {
        if (slf4j != null) {
            return new WireGuardLogger() {
                @Override
                public void info(String message) {
                    slf4j.info(message);
                }

                @Override
                public void warn(String message) {
                    slf4j.warn(message);
                }

                @Override
                public void error(String message, Throwable throwable) {
                    slf4j.error(message, throwable);
                }
            };
        }
        return new WireGuardLogger() {
            @Override
            public void info(String message) {
                FALLBACK_LOGGER.info(message);
            }

            @Override
            public void warn(String message) {
                FALLBACK_LOGGER.warning(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                FALLBACK_LOGGER.log(Level.SEVERE, message, throwable);
            }
        };
    }
}
