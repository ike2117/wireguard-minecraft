package com.github.ike2117.wireguard.bukkit;

import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.File;
import java.nio.file.Path;
import java.util.Locale;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Unified Bukkit / Spigot / Paper / Purpur / Folia plugin entrypoint.
 *
 * <p>All WireGuard UDP I/O, timers, and cryptographic handshakes execute strictly on dedicated
 * daemon threads, remaining fully Folia region-thread safe and zero-NMS across MC 1.17–1.21+.
 */
public final class BukkitWireGuardBootstrap extends JavaPlugin implements WireGuardPlatform {
    private static final Logger FALLBACK_LOGGER = Logger.getLogger("wireguard-minecraft-bukkit");

    private WireGuardBootstrapSupport support;

    @Override
    public void onEnable() {
        this.support = new WireGuardBootstrapSupport(this);
        PluginCommand cmd = getCommand("wireguard");
        if (cmd != null) {
            cmd.setExecutor(this);
        }
        this.support.startFromConfig();
    }

    @Override
    public void onDisable() {
        if (this.support != null) {
            this.support.stop();
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (this.support == null) {
            sender.sendMessage("WireGuard plugin is not initialized.");
            return true;
        }
        String sub = (args.length == 0) ? "status" : args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "status" -> sender.sendMessage(this.support.formatStatus());
            case "reload" -> {
                sender.sendMessage("Reloading WireGuard tunnel asynchronously...");
                Thread reloader = new Thread(
                    () -> {
                        this.support.reloadFromConfig();
                        logger().info(this.support.formatStatus());
                    },
                    "wireguard-reload-bukkit"
                );
                reloader.setDaemon(true);
                reloader.start();
            }
            case "handshake" -> {
                this.support.client().initiateHandshakeNow();
                sender.sendMessage("Triggered WireGuard handshake initiation.");
            }
            default -> sender.sendMessage("Usage: /" + label + " <status|reload|handshake>");
        }
        return true;
    }

    @Override
    public String platformName() {
        return "bukkit";
    }

    @Override
    public Path configDirectory() {
        File folder = getDataFolder();
        return folder != null ? folder.toPath() : Path.of("plugins", "WireGuardMinecraft");
    }

    @Override
    public WireGuardLogger logger() {
        Logger log = getLogger();
        Logger active = log != null ? log : FALLBACK_LOGGER;
        return new WireGuardLogger() {
            @Override
            public void info(String message) {
                active.info(message);
            }

            @Override
            public void warn(String message) {
                active.warning(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                active.log(Level.SEVERE, message, throwable);
            }
        };
    }
}
