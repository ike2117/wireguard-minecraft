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
 * Velocity 3.1.0+ proxy plugin entrypoint.
 *
 * <p>All {@code wireproxy} subprocess operations, watchdog restarts, and log pipes execute strictly
 * on dedicated daemon threads. Metadata is provided via {@code velocity-plugin.json}.
 */
public final class VelocityWireGuardBootstrap implements WireGuardPlatform {
    static final String PLATFORM_NAME = "velocity";
    /** Mirrors the {@code plugins/<plugin id>} directory Velocity injects via {@link DataDirectory}. */
    static final Path DEFAULT_CONFIG_DIR = Path.of("plugins", "wireguard_minecraft");
    private static final Logger FALLBACK_LOGGER = Logger.getLogger("wireguard-minecraft-velocity");

    private final ProxyServer proxyServer;
    private final Path dataDirectory;
    private final WireGuardLogger logger;

    private WireGuardBootstrapSupport support;
    private WireGuardCommandHandler commandHandler;
    private CommandMeta registeredCommandMeta;
    private boolean initialized;
    private boolean shutdown;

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
        this.dataDirectory = dataDirectory != null ? dataDirectory : DEFAULT_CONFIG_DIR;
        this.logger = createLogger(logger);
        this.support = support;
        this.commandHandler = commandHandler;
    }

    @Subscribe
    public synchronized void onProxyInitialize(ProxyInitializeEvent event) {
        if (this.shutdown || this.initialized) {
            return;
        }
        if (this.support == null) {
            this.support = new WireGuardBootstrapSupport(this);
        }
        if (this.commandHandler == null) {
            this.commandHandler = new WireGuardCommandHandler(this, this.support);
        }
        registerCommand();
        this.initialized = true;
        this.commandHandler.startAsync();
    }

    @Subscribe
    public synchronized void onProxyShutdown(ProxyShutdownEvent event) {
        this.shutdown = true;
        unregisterCommand();
        try {
            if (this.support != null) {
                this.support.close();
            }
        } finally {
            if (this.commandHandler != null) {
                this.commandHandler.close();
            }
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
            // Best effort: Velocity has no atomic register-if-absent, so another plugin can still
            // register an alias between these checks and register() below.
            boolean wireguardTaken = commandManager.hasCommand("wireguard");
            boolean wgTaken = commandManager.hasCommand("wg");
            if (wireguardTaken) {
                this.logger.warn("Skipping Velocity command '/wireguard' because another plugin already registered it.");
            }
            if (wgTaken) {
                this.logger.warn("Skipping Velocity command alias '/wg' because another plugin already registered it.");
            }
            if (wireguardTaken && wgTaken) {
                return;
            }

            CommandMeta.Builder builder;
            if (!wireguardTaken) {
                builder = commandManager.metaBuilder("wireguard");
                if (!wgTaken) {
                    builder = builder.aliases("wg");
                }
            } else {
                builder = commandManager.metaBuilder("wg");
            }
            CommandMeta meta = builder.plugin(this).build();
            // Recorded first so shutdown can also clean up a registration that failed part-way.
            this.registeredCommandMeta = meta;
            commandManager.register(meta, new VelocityWireGuardCommand(this.commandHandler, this.logger));
        } catch (Throwable t) {
            this.logger.error("Failed to register /wireguard command on Velocity.", t);
        }
    }

    /**
     * Unregisters only the aliases whose published metadata is still our own instance.
     *
     * <p>{@code unregister(CommandMeta)} is avoided because Velocity matches metadata by equality of
     * aliases and hints, which another plugin's replacement command can satisfy. Aliases without
     * published metadata (registration failed part-way) have no provable owner and are left alone.
     */
    private void unregisterCommand() {
        if (this.registeredCommandMeta == null || this.proxyServer == null) {
            this.registeredCommandMeta = null;
            return;
        }
        CommandMeta meta = this.registeredCommandMeta;
        this.registeredCommandMeta = null;
        try {
            CommandManager commandManager = this.proxyServer.getCommandManager();
            if (commandManager == null) {
                return;
            }
            for (String alias : meta.getAliases()) {
                // Isolated per alias so one failure does not prevent cleanup of the others.
                try {
                    // Best effort: Velocity has no atomic identity-based removal, so another plugin can
                    // still replace the alias in the tiny window between this check and unregister().
                    if (commandManager.getCommandMeta(alias) == meta) {
                        commandManager.unregister(alias);
                    }
                } catch (Throwable t) {
                    this.logger.warn("Failed to unregister /" + alias + " command on shutdown: "
                        + t.getClass().getSimpleName());
                }
            }
        } catch (Throwable t) {
            this.logger.warn("Failed to unregister /wireguard command on shutdown: " + t.getClass().getSimpleName());
        }
    }

    synchronized WireGuardBootstrapSupport support() {
        return this.support;
    }

    synchronized WireGuardCommandHandler commandHandler() {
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
                    if (throwable == null) {
                        slf4j.error(message);
                    } else {
                        slf4j.error(message, throwable);
                    }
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
                if (throwable == null) {
                    FALLBACK_LOGGER.severe(message);
                } else {
                    FALLBACK_LOGGER.log(Level.SEVERE, message, throwable);
                }
            }
        };
    }
}
