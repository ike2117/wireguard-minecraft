package com.github.ike2117.wireguard.bukkit;

import com.github.ike2117.wireguard.command.RttCommandHandler;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerCommandSendEvent;

/** Bukkit adapter for {@code /rtt}. Bukkit checks the permission of the command itself, see plugin.yml. */
final class BukkitRttCommand implements TabExecutor, Listener {
    private static final String OTHERS_PERMISSION = "wireguard.rtt.others";
    private static final String DETAILS_PERMISSION = "wireguard.rtt.details";

    private final Function<String, Player> playerByName;
    private final Supplier<Collection<? extends Player>> onlinePlayers;
    private final RttCommandHandler handler;
    private final String namespacedName;
    private final BiConsumer<CommandSender, Function<Consumer<String>, CompletableFuture<?>>> responder;

    /** @param responder runs a command with replies to a sender */
    BukkitRttCommand(
        Function<String, Player> playerByName,
        Supplier<Collection<? extends Player>> onlinePlayers,
        RttCommandHandler handler,
        String pluginName,
        BiConsumer<CommandSender, Function<Consumer<String>, CompletableFuture<?>>> responder
    ) {
        this.playerByName = playerByName;
        this.onlinePlayers = onlinePlayers;
        this.handler = handler;
        this.namespacedName = pluginName.toLowerCase(Locale.ROOT) + ":rtt";
        this.responder = responder;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        this.responder.accept(sender, reply -> this.handler.execute(args, new RttCommandHandler.Caller() {
            @Override
            public RttCommandHandler.PlayerRtt self() {
                return sender instanceof Player player ? read(player) : null;
            }

            @Override
            public RttCommandHandler.PlayerRtt find(String name) {
                Player player = playerByName.apply(name);
                return player != null && canSee(sender, player) ? read(player) : null;
            }

            @Override
            public boolean mayCheckOthers() {
                return isGranted(sender, OTHERS_PERMISSION);
            }

            @Override
            public boolean maySeeDetails() {
                return isGranted(sender, DETAILS_PERMISSION);
            }

            @Override
            public void reply(String message) {
                reply.accept(message);
            }
        }));
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        return RttCommandHandler.tabComplete(
            args,
            isGranted(sender, OTHERS_PERMISSION),
            () -> this.onlinePlayers.get().stream()
                .filter(player -> canSee(sender, player)).map(Player::getName).toList()
        );
    }

    /**
     * Bukkit also offers every command as {@code <plugin>:<command>}. For a command that everyone may use, that would
     * show all players the name of this plugin.
     */
    @EventHandler
    public void onCommandsSent(PlayerCommandSendEvent event) {
        if (!BukkitWireGuardBootstrap.isAuthorized(event.getPlayer())) {
            event.getCommands().remove(this.namespacedName);
        }
    }

    private static boolean isGranted(CommandSender sender, String permission) {
        return BukkitWireGuardBootstrap.isAuthorized(sender) || sender.hasPermission(permission);
    }

    /** Vanished players count as offline. */
    private static boolean canSee(CommandSender sender, Player player) {
        return !(sender instanceof Player viewer) || viewer.canSee(player);
    }

    private static RttCommandHandler.PlayerRtt read(Player player) {
        return new RttCommandHandler.PlayerRtt(player.getName(), player.getUniqueId(), player.getPing(), null);
    }
}
