package com.github.ike2117.wireguard.velocity;

import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.ConsoleCommandSource;
import java.util.List;
import java.util.Objects;
import net.kyori.adventure.text.Component;

/**
 * Velocity {@link SimpleCommand} adapter for {@code /wireguard} (alias {@code /wg}).
 *
 * <p>Fails closed: only console or sources explicitly granted {@code wireguard.admin} may execute
 * or tab-complete subcommands. Reply delivery failures never abort lifecycle operations and never
 * log command message contents.
 */
final class VelocityWireGuardCommand implements SimpleCommand {
    static final String ADMIN_PERMISSION = "wireguard.admin";

    private final WireGuardCommandHandler commandHandler;
    private final WireGuardLogger logger;

    VelocityWireGuardCommand(WireGuardCommandHandler commandHandler, WireGuardLogger logger) {
        this.commandHandler = commandHandler;
        this.logger = Objects.requireNonNull(logger, "logger");
    }

    @Override
    public void execute(Invocation invocation) {
        if (invocation == null) {
            return;
        }
        CommandSource source = invocation.source();
        if (source == null) {
            return;
        }
        if (!isAuthorized(source)) {
            deliverReplySafely(source, this.logger, "You do not have permission to manage WireGuard.");
            return;
        }
        if (this.commandHandler == null) {
            deliverReplySafely(source, this.logger, "WireGuard plugin is not initialized.");
            return;
        }
        String alias = invocation.alias();
        this.commandHandler.execute(
            invocation.arguments(),
            message -> deliverReplySafely(source, this.logger, usageForAlias(message, alias))
        );
    }

    /** Only {@code /wg} may be registered, so usage must name the command that was actually invoked. */
    private static String usageForAlias(String message, String alias) {
        return WireGuardCommandHandler.USAGE.equals(message) && alias != null && !alias.isBlank()
            ? message.replace("/wireguard", "/" + alias)
            : message;
    }

    @Override
    public List<String> suggest(Invocation invocation) {
        if (invocation == null || !isAuthorized(invocation.source()) || this.commandHandler == null) {
            return List.of();
        }
        return this.commandHandler.tabComplete(invocation.arguments());
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        return invocation != null && isAuthorized(invocation.source());
    }

    static boolean isAuthorized(CommandSource source) {
        return isAuthorized(source, ADMIN_PERMISSION);
    }

    /** Whether the source is the console or was explicitly granted {@code permission}. */
    static boolean isAuthorized(CommandSource source, String permission) {
        if (source == null) {
            return false;
        }
        if (source instanceof ConsoleCommandSource) {
            return true;
        }
        try {
            return source.hasPermission(permission);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void deliverReplySafely(CommandSource source, WireGuardLogger logger, String message) {
        if (message == null) {
            return;
        }
        try {
            source.sendMessage(Component.text(message));
        } catch (Throwable t) {
            logger.warn("Failed to deliver command reply: " + t.getClass().getSimpleName());
        }
    }
}
