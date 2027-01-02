package com.github.ike2117.wireguard.command;

import com.github.ike2117.wireguard.TunnelRtt;
import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.WireProxyState;
import com.github.ike2117.wireguard.WireProxyStatus;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * Platform-agnostic admin command handler shared across Bukkit/Spigot/Paper/Folia, Fabric, Forge, and NeoForge.
 *
 * <p>Supports {@code start}, {@code stop}, {@code restart}, {@code status}, {@code reload}, and {@code rtt}.
 * All blocking lifecycle operations run asynchronously on a daemon executor, and reply callbacks are
 * isolated with {@code try/catch} so a failing sender never aborts lifecycle execution. Never outputs
 * private keys or secrets.
 */
public final class WireGuardCommandHandler implements AutoCloseable {
    public static final List<String> SUBCOMMANDS = List.of("start", "stop", "restart", "status", "reload", "rtt");
    public static final String USAGE = "Usage: /wireguard <command>";

    private final WireGuardPlatform platform;
    private final WireProxyManager manager;
    private final Executor executor;
    private final boolean ownsExecutor;
    private final RttCommandHandler rtt;

    public WireGuardCommandHandler(WireGuardPlatform platform, WireGuardBootstrapSupport support) {
        this(platform, support.manager());
    }

    public WireGuardCommandHandler(WireGuardPlatform platform, WireProxyManager manager) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = Objects.requireNonNull(manager, "manager");
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "wireguard-cmd-" + platform.platformName());
            t.setDaemon(true);
            return t;
        });
        this.ownsExecutor = true;
        this.rtt = new RttCommandHandler(manager);
    }

    public WireGuardCommandHandler(WireGuardPlatform platform, WireProxyManager manager, Executor executor) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = Objects.requireNonNull(manager, "manager");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.ownsExecutor = false;
        this.rtt = new RttCommandHandler(manager);
    }

    /** The handler of the separate {@code /rtt} command, which all players may use. */
    public RttCommandHandler rtt() {
        return rtt;
    }

    /**
     * Starts the tunnel on the command executor, so server boot never waits for binary hashing or extraction.
     */
    public void startAsync() {
        try {
            executor.execute(manager::start);
        } catch (RejectedExecutionException ignored) {
            // Shutting down before startup task ran.
        }
    }

    /**
     * Executes a {@code /wireguard} (or {@code /wg}) command invocation.
     *
     * @return done after the last reply
     */
    public CompletableFuture<?> execute(String[] args, Consumer<String> reply) {
        Objects.requireNonNull(reply, "reply");
        String sub = (args == null || args.length == 0 || args[0] == null || args[0].isBlank())
            ? "status"
            : args[0].trim().toLowerCase(Locale.ROOT);

        return switch (sub) {
            case "status" -> handleStatus(reply);
            case "start" -> handleStart(reply);
            case "stop" -> handleStop(reply);
            case "restart" -> handleRestart(reply);
            case "reload" -> handleReload(reply);
            // Not on the executor, where a slow measurement would delay a stop.
            case "rtt" -> rtt.replyTunnelRtt(message -> safeReply(reply, message), true);
            default -> {
                safeReply(reply, USAGE);
                safeReply(reply, "  " + String.join(", ", SUBCOMMANDS));
                yield CompletableFuture.completedFuture(null);
            }
        };
    }

    /**
     * Computes tab completions for the first argument of {@code /wireguard <subcommand>}.
     */
    public List<String> tabComplete(String[] args) {
        if (args == null || args.length == 0) {
            return SUBCOMMANDS;
        }
        if (args.length == 1) {
            String prefix = args[0] == null ? "" : args[0].trim().toLowerCase(Locale.ROOT);
            return SUBCOMMANDS.stream()
                .filter(cmd -> cmd.startsWith(prefix))
                .toList();
        }
        return List.of();
    }

    /** One reply per line, short enough for the chat. Without paths, which are far too long for it. */
    public List<String> formatStatus(WireProxyStatus s) {
        List<String> lines = new ArrayList<>();
        lines.add("WireGuard (" + platform.platformName() + "): " + s.state().label());
        if (s.pid() > 0) {
            lines.add("  Process: PID " + s.pid() + ", up " + TunnelRtt.duration(s.uptimeSeconds()));
        }
        if (s.lastExitCode() != null) {
            lines.add("  Last exit code: " + s.lastExitCode());
        }
        if (s.restartCount() > 0) {
            lines.add("  Restarts: " + s.restartCount());
        }
        if (s.detailMessage() != null && !s.detailMessage().isBlank()) {
            lines.add("  " + s.detailMessage());
        }
        if (s.publicKey() != null && s.state() != WireProxyState.STOPPED) {
            // On a line of its own, so that it can be copied.
            lines.add("  Public key:");
            lines.add(s.publicKey());
        }
        return lines;
    }

    /**
     * A running process does not mean that WireGuard reaches its peers, so this asks them. The rest does not wait for
     * them: an answer can take seconds, and RCON only sees what is replied at once.
     */
    private CompletableFuture<?> handleStatus(Consumer<String> reply) {
        WireProxyStatus status = manager.status();
        formatStatus(status).forEach(line -> safeReply(reply, line));
        if (status.state() != WireProxyState.RUNNING) {
            return CompletableFuture.completedFuture(null);
        }
        CompletableFuture<List<TunnelRtt>> measurement = manager.measureTunnelRtt();
        if (!measurement.isDone()) {
            safeReply(reply, "Tunnel: checking...");
        }
        return measurement.whenComplete((results, failure) -> (failure == null
            ? formatTunnel(results)
            : List.of("Tunnel: not checked", "  " + RttCommandHandler.reason(failure))
        ).forEach(line -> safeReply(reply, line)));
    }

    static List<String> formatTunnel(List<TunnelRtt> results) {
        boolean several = results.size() > 1;
        List<String> lines = new ArrayList<>();
        if (results.stream().anyMatch(result -> result.kind() == TunnelRtt.Kind.ESTIMATE)) {
            // An external binary that cannot measure: this is the past, and the tunnel may have failed since.
            lines.add("Tunnel: no live check");
            for (TunnelRtt result : results) {
                lines.add("  " + (several ? result.peer() + ": " : "") + "last handshake "
                    + TunnelRtt.duration(result.handshakeAgeSeconds()) + " ago");
            }
            return lines;
        }
        List<TunnelRtt> failed = results.stream().filter(result ->
            result.kind() == TunnelRtt.Kind.UNREACHABLE || result.kind() == TunnelRtt.Kind.IGNORED).toList();
        if (failed.isEmpty()) {
            lines.add("Tunnel: connected" + (several ? " (" + results.size() + " peers)" : ""));
        } else if (!several) {
            lines.add("Tunnel: peer " + problem(failed.get(0)));
        } else {
            lines.add("Tunnel: " + (results.size() - failed.size()) + " of " + results.size() + " peers connected");
            failed.forEach(result -> lines.add("  " + result.peer() + ": " + problem(result)));
        }
        return lines;
    }

    private static String problem(TunnelRtt result) {
        return result.kind() == TunnelRtt.Kind.IGNORED ? "has this server's own key" : "is not replying";
    }

    /** A short first line, and the reason on a second one. */
    private void replyWithDetail(Consumer<String> reply, String message, String detail) {
        safeReply(reply, message);
        if (detail != null && !detail.isBlank()) {
            safeReply(reply, "  " + detail);
        }
    }

    /** What a start or a restart led to, if it did not fail. The process starts asynchronously. */
    private void replyStarted(Consumer<String> reply, WireProxyStatus after, String done) {
        if (after.state() == WireProxyState.RUNNING) {
            safeReply(reply, "WireGuard " + done + " (PID " + after.pid() + ").");
        } else {
            safeReply(reply, "WireGuard is " + after.state().label() + ".");
        }
        if (after.state() != WireProxyState.STOPPED) {
            // Without a name, since only an alias of the command may be registered.
            safeReply(reply, "  The status command checks the tunnel.");
        }
    }

    private void safeReply(Consumer<String> reply, String message) {
        try {
            reply.accept(message);
        } catch (Throwable t) {
            platform.logger().warn("Failed to deliver command reply (" + message + "): " + t);
        }
    }

    private CompletableFuture<?> submit(Consumer<String> reply, Runnable operation) {
        try {
            return CompletableFuture.runAsync(() -> {
                try {
                    operation.run();
                } catch (RuntimeException e) {
                    platform.logger().error("WireGuard command failed", e); // The future would hide it.
                }
            }, executor);
        } catch (RejectedExecutionException e) {
            safeReply(reply, "WireGuard is shutting down.");
            return CompletableFuture.completedFuture(null);
        }
    }

    // The current state is inspected on the executor so that it reflects commands queued before this one.
    private CompletableFuture<?> handleStart(Consumer<String> reply) {
        return submit(reply, () -> {
            WireProxyStatus before = manager.status();
            if (before.state() == WireProxyState.RUNNING
                || before.state() == WireProxyState.STARTING
                || before.state() == WireProxyState.RESTARTING) {
                safeReply(reply, "WireGuard is already " + before.state().label() + ".");
                return;
            }
            safeReply(reply, "Starting WireGuard...");
            manager.start();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                replyWithDetail(reply, "WireGuard not started: not configured.", after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                replyWithDetail(reply, "WireGuard failed to start.", after.detailMessage());
            } else {
                replyStarted(reply, after, "started");
            }
        });
    }

    private CompletableFuture<?> handleStop(Consumer<String> reply) {
        return submit(reply, () -> {
            if (manager.state() == WireProxyState.STOPPED) {
                safeReply(reply, "WireGuard is already stopped.");
                return;
            }
            safeReply(reply, "Stopping WireGuard...");
            manager.stop();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.FAILED) {
                replyWithDetail(reply, "WireGuard failed to stop.", after.detailMessage());
            } else {
                safeReply(reply, "WireGuard stopped.");
            }
        });
    }

    private CompletableFuture<?> handleRestart(Consumer<String> reply) {
        safeReply(reply, "Restarting WireGuard...");
        return submit(reply, () -> {
            manager.reload();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                replyWithDetail(reply, "WireGuard stopped: not configured.", after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                replyWithDetail(reply, "WireGuard restart failed.", after.detailMessage());
            } else {
                replyStarted(reply, after, "restarted");
            }
        });
    }

    private CompletableFuture<?> handleReload(Consumer<String> reply) {
        safeReply(reply, "Reloading WireGuard config...");
        return submit(reply, () -> {
            manager.reload();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                replyWithDetail(reply, "WireGuard stopped: not configured.", after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                replyWithDetail(reply, "WireGuard reload failed.", after.detailMessage());
            } else {
                replyStarted(reply, after, "reloaded");
            }
        });
    }

    @Override
    public void close() {
        if (ownsExecutor && executor instanceof ExecutorService service) {
            service.shutdownNow();
        }
    }
}
