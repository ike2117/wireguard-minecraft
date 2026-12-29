package com.github.ike2117.wireguard.bukkit;

import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.command.TabExecutor;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Unified Bukkit / Spigot / Paper / Purpur / Folia plugin entrypoint.
 *
 * <p>All {@code wireproxy} subprocess operations, watchdog restarts, and log pipes execute strictly
 * on dedicated daemon threads, remaining fully Folia region-thread safe and zero-NMS across MC 1.17–1.21+.
 */
public final class BukkitWireGuardBootstrap extends JavaPlugin implements WireGuardPlatform, TabExecutor {
    private static final Logger FALLBACK_LOGGER = Logger.getLogger("wireguard-minecraft-bukkit");
    private static final String ADMIN_PERMISSION = "wireguard.admin";

    private WireGuardBootstrapSupport support;
    private WireGuardCommandHandler commandHandler;

    @Override
    public void onEnable() {
        this.support = new WireGuardBootstrapSupport(this);
        this.commandHandler = new WireGuardCommandHandler(this, this.support);

        PluginCommand cmd = getCommand("wireguard");
        if (cmd != null) {
            cmd.setExecutor(this);
            cmd.setTabCompleter(this);
        }
        this.commandHandler.startAsync();
    }

    @Override
    public void onDisable() {
        if (this.support != null) {
            this.support.close();
        }
        if (this.commandHandler != null) {
            this.commandHandler.close();
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!isAuthorized(sender)) {
            sender.sendMessage("You do not have permission to manage WireGuard.");
            return true;
        }
        if (this.commandHandler == null) {
            sender.sendMessage("WireGuard plugin is not initialized.");
            return true;
        }
        this.commandHandler.execute(args, sender::sendMessage);
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (!isAuthorized(sender) || this.commandHandler == null) {
            return List.of();
        }
        return this.commandHandler.tabComplete(args);
    }

    private static boolean isAuthorized(CommandSender sender) {
        return sender instanceof ConsoleCommandSender
            || sender.isOp()
            || sender.hasPermission(ADMIN_PERMISSION);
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
