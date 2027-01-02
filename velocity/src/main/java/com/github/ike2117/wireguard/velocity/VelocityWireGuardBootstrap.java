package com.github.ike2117.wireguard.velocity;

import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import com.google.inject.Inject;
import com.velocitypowered.api.command.Command;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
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
    private final List<CommandMeta> registeredCommandMetas = new ArrayList<>();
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
        registerCommands();
        this.initialized = true;
        this.commandHandler.startAsync();
    }

    @Subscribe
    public synchronized void onProxyShutdown(ProxyShutdownEvent event) {
        this.shutdown = true;
        unregisterCommands();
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

    private void registerCommands() {
        if (this.proxyServer == null) {
            this.logger.warn("ProxyServer is unavailable; skipping command registration.");
            return;
        }
        try {
            CommandManager commandManager = this.proxyServer.getCommandManager();
            if (commandManager == null) {
                this.logger.warn("CommandManager is unavailable; skipping command registration.");
                return;
            }
            register(commandManager, new VelocityWireGuardCommand(this.commandHandler, this.logger), "wireguard", "wg");
            register(commandManager, new VelocityRttCommand(this.proxyServer, this.commandHandler.rtt(), this.logger), "rtt");
        } catch (Throwable t) {
            this.logger.error("Failed to register commands on Velocity.", t);
        }
    }

    /** Registers a command under those of {@code names} that no other plugin has registered. */
    private void register(CommandManager commandManager, Command command, String... names) {
        try {
            // Best effort: Velocity has no atomic register-if-absent, so another plugin can still
            // register an alias between these checks and register() below.
            List<String> free = new ArrayList<>();
            for (String name : names) {
                if (commandManager.hasCommand(name)) {
                    this.logger.warn(
                        "Skipping Velocity command '/" + name + "' because another plugin already registered it.");
                } else {
                    free.add(name);
                }
            }
            if (free.isEmpty()) {
                return;
            }
            CommandMeta.Builder builder = commandManager.metaBuilder(free.get(0));
            if (free.size() > 1) {
                builder = builder.aliases(free.subList(1, free.size()).toArray(new String[0]));
            }
            CommandMeta meta = builder.plugin(this).build();
            // Recorded first so shutdown can also clean up a registration that failed part-way.
            this.registeredCommandMetas.add(meta);
            commandManager.register(meta, command);
        } catch (Throwable t) {
            this.logger.error("Failed to register /" + names[0] + " command on Velocity.", t);
        }
    }

    /**
     * Unregisters only the aliases whose published metadata is still our own instance.
     *
     * <p>{@code unregister(CommandMeta)} is avoided because Velocity matches metadata by equality of
     * aliases and hints, which another plugin's replacement command can satisfy. Aliases without
     * published metadata (registration failed part-way) have no provable owner and are left alone.
     */
    private void unregisterCommands() {
        List<CommandMeta> metas = List.copyOf(this.registeredCommandMetas);
        this.registeredCommandMetas.clear();
        if (metas.isEmpty()) {
            return;
        }
        try {
            CommandManager commandManager = this.proxyServer.getCommandManager();
            if (commandManager == null) {
                return;
            }
            for (CommandMeta meta : metas) {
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
            }
        } catch (Throwable t) {
            this.logger.warn("Failed to unregister commands on shutdown: " + t.getClass().getSimpleName());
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
