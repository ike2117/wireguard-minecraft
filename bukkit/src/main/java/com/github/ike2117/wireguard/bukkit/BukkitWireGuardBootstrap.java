package com.github.ike2117.wireguard.bukkit;

import com.github.ike2117.wireguard.command.SingleResponse;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.PublicReflection;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.File;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.command.ProxiedCommandSender;
import org.bukkit.command.RemoteConsoleCommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.plugin.Plugin;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Unified Bukkit / Spigot / Paper / Purpur / Folia plugin entrypoint.
 *
 * <p>All {@code wireproxy} subprocess operations, watchdog restarts, and log pipes execute strictly
 * on dedicated daemon threads. Player command replies are dispatched back onto Folia's entity scheduler
 * or Bukkit's main scheduler when available so off-thread player feedback stays safe.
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

        setExecutor("wireguard", this);
        BukkitRttCommand rtt = new BukkitRttCommand(
            Bukkit::getPlayerExact,
            Bukkit::getOnlinePlayers,
            this.commandHandler.rtt(),
            getName(),
            this::respond
        );
        setExecutor("rtt", rtt);
        getServer().getPluginManager().registerEvents(rtt, this);
        this.commandHandler.startAsync();
    }

    private void setExecutor(String name, TabExecutor executor) {
        PluginCommand cmd = getCommand(name);
        if (cmd != null) {
            cmd.setExecutor(executor);
            cmd.setTabCompleter(executor);
        }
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
        respond(sender, reply -> this.commandHandler.execute(args, reply));
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (!isAuthorized(sender) || this.commandHandler == null) {
            return List.of();
        }
        return this.commandHandler.tabComplete(args);
    }

    /** Runs a command with the kind of replies that its sender can take. */
    private void respond(CommandSender sender, Function<Consumer<String>, CompletableFuture<?>> command) {
        respond(sender, this::deliverReplySafely, logger()::info, command);
    }

    static void respond(
        CommandSender sender,
        BiConsumer<CommandSender, String> deliver,
        Consumer<String> log,
        Function<Consumer<String>, CompletableFuture<?>> command
    ) {
        CommandSender caller = sender instanceof ProxiedCommandSender proxied ? proxied.getCaller() : sender;
        if (caller instanceof RemoteConsoleCommandSender) {
            SingleResponse.run(sender::sendMessage, log, command);
        } else {
            command.apply(message -> deliver.accept(sender, message));
        }
    }

    private void deliverReplySafely(CommandSender sender, String message) {
        if (sender instanceof ConsoleCommandSender) {
            sender.sendMessage(message);
            return;
        }
        if (!isEnabled()) {
            logger().info(message);
            return;
        }
        // 1. Folia / Paper 1.20+: Entity#getScheduler().run(Plugin, Consumer<ScheduledTask>, Runnable)
        if (tryFoliaEntityReply(sender, message)) {
            return;
        }
        // 2. Classic Bukkit / Spigot / Paper main-thread scheduler
        try {
            if (Bukkit.isPrimaryThread()) {
                sender.sendMessage(message);
            } else {
                Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(message));
            }
            return;
        } catch (UnsupportedOperationException ignored) {
            // Folia throws UnsupportedOperationException for legacy BukkitScheduler when sender is not an Entity.
        } catch (Throwable ignored) {
            // Fall back to logger if scheduler is unavailable during shutdown.
        }
        logger().info(message);
    }

    private boolean tryFoliaEntityReply(CommandSender sender, String message) {
        try {
            Method getScheduler = sender.getClass().getMethod("getScheduler");
            Object entityScheduler = getScheduler.invoke(sender);
            if (entityScheduler == null) {
                return false;
            }
            Method run = PublicReflection.findMethod(
                entityScheduler.getClass(),
                "run",
                Plugin.class,
                Consumer.class,
                Runnable.class
            );
            Consumer<Object> task = scheduled -> sender.sendMessage(message);
            run.invoke(entityScheduler, this, task, null);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean isAuthorized(CommandSender sender) {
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
