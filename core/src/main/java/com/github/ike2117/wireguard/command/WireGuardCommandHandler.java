package com.github.ike2117.wireguard.command;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.WireProxyState;
import com.github.ike2117.wireguard.WireProxyStatus;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * Platform-agnostic admin command handler shared across Bukkit/Spigot/Paper/Folia, Fabric, Forge, and NeoForge.
 *
 * <p>Supports {@code start}, {@code stop}, {@code restart}, {@code status}, and {@code reload}.
 * All blocking lifecycle operations run asynchronously on a daemon executor, and reply callbacks are
 * isolated with {@code try/catch} so a failing sender never aborts lifecycle execution. Never outputs
 * private keys or secrets.
 */
public final class WireGuardCommandHandler implements AutoCloseable {
    public static final List<String> SUBCOMMANDS = List.of("start", "stop", "restart", "status", "reload");
    public static final String USAGE = "Usage: /wireguard <start|stop|restart|status|reload>";

    private final WireGuardPlatform platform;
    private final WireProxyManager manager;
    private final Executor executor;
    private final boolean ownsExecutor;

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
    }

    public WireGuardCommandHandler(WireGuardPlatform platform, WireProxyManager manager, Executor executor) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.manager = Objects.requireNonNull(manager, "manager");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.ownsExecutor = false;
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
     */
    public void execute(String[] args, Consumer<String> reply) {
        Objects.requireNonNull(reply, "reply");
        String sub = (args == null || args.length == 0 || args[0] == null || args[0].isBlank())
            ? "status"
            : args[0].trim().toLowerCase(Locale.ROOT);

        switch (sub) {
            case "status" -> safeReply(reply, formatDetailedStatus(manager.status()));
            case "start" -> handleStart(reply);
            case "stop" -> handleStop(reply);
            case "restart" -> handleRestart(reply);
            case "reload" -> handleReload(reply);
            default -> safeReply(reply, USAGE);
        }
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

    public String formatDetailedStatus(WireProxyStatus s) {
        StringBuilder sb = new StringBuilder();
        sb.append("WireGuard [").append(platform.platformName()).append("] ")
            .append("state=").append(s.state());
        if (s.state() == WireProxyState.RUNNING) {
            sb.append(" (wireproxy process running; handshake not verified)");
        }
        if (s.pid() > 0) {
            sb.append(", pid=").append(s.pid())
                .append(", uptime=").append(s.uptimeSeconds()).append('s');
        }
        sb.append(", restarts=").append(s.restartCount());
        if (s.binaryPath() != null) {
            sb.append(", binary=").append(s.binaryPath());
        }
        if (s.configPath() != null) {
            sb.append(", config=").append(s.configPath());
        }
        if (s.publicKey() != null) {
            sb.append(", publicKey=").append(s.publicKey());
        }
        if (s.lastExitCode() != null) {
            sb.append(", lastExit=").append(s.lastExitCode());
        }
        if (s.detailMessage() != null && !s.detailMessage().isBlank()) {
            sb.append(", detail=").append(s.detailMessage());
        }
        return sb.toString();
    }

    private void safeReply(Consumer<String> reply, String message) {
        try {
            reply.accept(message);
        } catch (Throwable t) {
            platform.logger().warn("Failed to deliver command reply (" + message + "): " + t);
        }
    }

    private void submit(Consumer<String> reply, Runnable operation) {
        try {
            executor.execute(operation);
        } catch (RejectedExecutionException e) {
            safeReply(reply, "WireGuard is shutting down.");
        }
    }

    // The current state is inspected on the executor so that it reflects commands queued before this one.
    private void handleStart(Consumer<String> reply) {
        submit(reply, () -> {
            WireProxyStatus before = manager.status();
            if (before.state() == WireProxyState.RUNNING
                || before.state() == WireProxyState.STARTING
                || before.state() == WireProxyState.RESTARTING) {
                safeReply(reply, "WireGuard (wireproxy) is already active: " + formatDetailedStatus(before));
                return;
            }
            safeReply(reply, "Starting WireGuard (wireproxy)...");
            manager.start();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                safeReply(reply, "WireGuard not started (configuration incomplete): " + after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                safeReply(reply, "WireGuard failed to start: " + after.detailMessage());
            } else {
                safeReply(reply, "WireGuard start initiated: " + formatDetailedStatus(after));
            }
        });
    }

    private void handleStop(Consumer<String> reply) {
        submit(reply, () -> {
            if (manager.state() == WireProxyState.STOPPED) {
                safeReply(reply, "WireGuard (wireproxy) is already stopped.");
                return;
            }
            safeReply(reply, "Stopping WireGuard (wireproxy)...");
            manager.stop();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.FAILED) {
                safeReply(reply, "WireGuard stop failed: " + formatDetailedStatus(after));
            } else {
                safeReply(reply, "WireGuard (wireproxy) stopped cleanly. " + formatDetailedStatus(after));
            }
        });
    }

    private void handleRestart(Consumer<String> reply) {
        safeReply(reply, "Restarting WireGuard (wireproxy)...");
        submit(reply, () -> {
            manager.reload();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                safeReply(reply, "WireGuard stopped; not restarted (configuration incomplete): " + after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                safeReply(reply, "WireGuard restart failed: " + after.detailMessage());
            } else {
                safeReply(reply, "WireGuard restarted: " + formatDetailedStatus(after));
            }
        });
    }

    private void handleReload(Consumer<String> reply) {
        safeReply(reply, "Reloading wireproxy.conf and environment overrides...");
        submit(reply, () -> {
            manager.reload();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                safeReply(
                    reply,
                    "WireGuard reloaded and halted gracefully (configuration incomplete): " + after.detailMessage()
                );
            } else if (after.state() == WireProxyState.FAILED) {
                safeReply(reply, "WireGuard reload failed: " + after.detailMessage());
            } else {
                safeReply(reply, "WireGuard reloaded: " + formatDetailedStatus(after));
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
