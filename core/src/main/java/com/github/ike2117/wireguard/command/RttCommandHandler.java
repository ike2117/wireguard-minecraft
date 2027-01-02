package com.github.ike2117.wireguard.command;

import com.github.ike2117.wireguard.TunnelRtt;
import com.github.ike2117.wireguard.WireProxyManager;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Platform-agnostic handler for {@code /rtt [player]}.
 *
 * <p>Every player may run {@code /rtt}, so a reply to a caller without further permissions contains only the own
 * round-trip time: nothing about WireGuard, proxies, addresses or other players.
 */
public final class RttCommandHandler {
    /** {@link PlayerRtt#millis} if the platform has no measurement yet. */
    public static final long UNKNOWN = -1;

    private static final CompletableFuture<?> DONE = CompletableFuture.completedFuture(null);

    private final WireProxyManager manager;

    /**
     * @param path what {@code millis} covers, if that is not the whole way to the player. Only shown with details.
     */
    public record PlayerRtt(String name, UUID id, long millis, String path) {}

    /** Whoever runs the command. Called on the thread that runs it, except for {@link #reply}. */
    public interface Caller {
        /** @return {@code null} if the caller is not a player */
        PlayerRtt self();

        /** @return {@code null} if there is no such player, or if the caller may not know about them */
        PlayerRtt find(String name);

        boolean mayCheckOthers();

        /** Whether the caller may see the path of the measurement and the round-trip time of the tunnel. */
        boolean maySeeDetails();

        /** Can be called on any thread. */
        void reply(String message);
    }

    RttCommandHandler(WireProxyManager manager) {
        this.manager = Objects.requireNonNull(manager, "manager");
    }

    /** @return done after the last reply */
    public CompletableFuture<?> execute(String[] args, Caller caller) {
        if (args.length > 0 && !caller.mayCheckOthers()) {
            // Before any lookup, so that the reply does not tell who is online.
            caller.reply("No permission to check other players.");
            return DONE;
        }
        if (args.length > 1) {
            caller.reply("Usage: /rtt [player]");
            return DONE;
        }
        if (args.length == 1) {
            PlayerRtt player = caller.find(args[0]);
            if (player == null) {
                caller.reply("That player is not online.");
            } else {
                replyPlayerRtt(caller, player, player.name() + "'s RTT");
            }
            return DONE;
        }
        PlayerRtt self = caller.self();
        if (self == null) {
            caller.reply("Usage: /rtt <player>");
        } else {
            replyPlayerRtt(caller, self, "Your RTT");
        }
        return caller.maySeeDetails() ? replyTunnelRtt(caller::reply, false) : DONE;
    }

    /**
     * Completes a player name.
     *
     * @param names players that the caller may know about. Only called if it is needed, as every player can ask.
     */
    public static List<String> tabComplete(
        String[] args,
        boolean mayCheckOthers,
        Supplier<? extends Collection<String>> names
    ) {
        if (!mayCheckOthers || args.length > 1) {
            return List.of();
        }
        String prefix = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
        return names.get().stream().filter(name -> name.toLowerCase(Locale.ROOT).startsWith(prefix)).sorted().toList();
    }

    private static void replyPlayerRtt(Caller caller, PlayerRtt player, String subject) {
        long millis = player.millis();
        String path = player.path();
        int bedrock = GeyserPing.of(player.id());
        if (bedrock > 0) {
            millis = bedrock;
            path = "Bedrock client <-> Geyser";
        }
        if (millis < 0) {
            caller.reply(subject + ": unavailable (try again soon)");
            return;
        }
        caller.reply(subject + ": " + millis + " ms" + (millis == 0 ? " (may still be measuring)" : ""));
        if (path != null && caller.maySeeDetails()) {
            caller.reply("  Path: " + path);
        }
    }

    static String reason(Throwable failure) {
        return failure instanceof TimeoutException ? "wireproxy did not answer" : failure.getMessage();
    }

    /** For admins only. @return done after the last reply */
    CompletableFuture<?> replyTunnelRtt(Consumer<String> reply, boolean announce) {
        CompletableFuture<List<TunnelRtt>> measurement = manager.measureTunnelRtt();
        if (announce && !measurement.isDone()) {
            reply.accept("Measuring tunnel RTT...");
        }
        return measurement.whenComplete((results, failure) -> {
            if (failure != null) {
                reply.accept("Tunnel RTT: unavailable");
                reply.accept("  " + reason(failure));
            } else if (results.size() == 1) {
                reply.accept("Tunnel RTT: " + results.get(0).rtt());
                reply.accept("  " + results.get(0).detail());
            } else {
                reply.accept("Tunnel RTT (" + results.size() + " peers):");
                for (TunnelRtt result : results) {
                    reply.accept("  " + result.peer() + ": " + result.rtt());
                    reply.accept("    " + result.detail());
                }
            }
        });
    }
}
