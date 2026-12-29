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
 * All blocking lifecycle operations run asynchronously on a daemon executor so Minecraft main/region threads
 * are never blocked (Folia-safe). Never outputs private keys or secrets.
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
        executor.execute(manager::start);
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
            case "status" -> reply.accept(formatDetailedStatus(manager.status()));
            case "start" -> handleStart(reply);
            case "stop" -> handleStop(reply);
            case "restart" -> handleRestart(reply);
            case "reload" -> handleReload(reply);
            default -> reply.accept(USAGE);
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
        if (s.lastExitCode() != null) {
            sb.append(", lastExit=").append(s.lastExitCode());
        }
        if (s.detailMessage() != null && !s.detailMessage().isBlank()) {
            sb.append(", detail=").append(s.detailMessage());
        }
        return sb.toString();
    }

    private void submit(Consumer<String> reply, Runnable operation) {
        try {
            executor.execute(operation);
        } catch (RejectedExecutionException e) {
            reply.accept("WireGuard is shutting down.");
        }
    }

    // The current state is inspected on the executor so that it reflects commands queued before this one.
    private void handleStart(Consumer<String> reply) {
        submit(reply, () -> {
            WireProxyStatus before = manager.status();
            if (before.state() == WireProxyState.RUNNING
                || before.state() == WireProxyState.STARTING
                || before.state() == WireProxyState.RESTARTING) {
                reply.accept("WireGuard (wireproxy) is already active: " + formatDetailedStatus(before));
                return;
            }
            reply.accept("Starting WireGuard (wireproxy)...");
            manager.start();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                reply.accept("WireGuard not started (configuration incomplete): " + after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                reply.accept("WireGuard failed to start: " + after.detailMessage());
            } else {
                reply.accept("WireGuard start initiated: " + formatDetailedStatus(after));
            }
        });
    }

    private void handleStop(Consumer<String> reply) {
        submit(reply, () -> {
            if (manager.state() == WireProxyState.STOPPED) {
                reply.accept("WireGuard (wireproxy) is already stopped.");
                return;
            }
            reply.accept("Stopping WireGuard (wireproxy)...");
            manager.stop();
            reply.accept("WireGuard (wireproxy) stopped cleanly. " + formatDetailedStatus(manager.status()));
        });
    }

    private void handleRestart(Consumer<String> reply) {
        reply.accept("Restarting WireGuard (wireproxy)...");
        submit(reply, () -> {
            manager.reload();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                reply.accept("WireGuard stopped; not restarted (configuration incomplete): " + after.detailMessage());
            } else if (after.state() == WireProxyState.FAILED) {
                reply.accept("WireGuard restart failed: " + after.detailMessage());
            } else {
                reply.accept("WireGuard restarted: " + formatDetailedStatus(after));
            }
        });
    }

    private void handleReload(Consumer<String> reply) {
        reply.accept("Reloading wireproxy.conf and environment overrides...");
        submit(reply, () -> {
            manager.reload();
            WireProxyStatus after = manager.status();
            if (after.state() == WireProxyState.UNCONFIGURED) {
                reply.accept(
                    "WireGuard reloaded and halted gracefully (configuration incomplete): " + after.detailMessage()
                );
            } else if (after.state() == WireProxyState.FAILED) {
                reply.accept("WireGuard reload failed: " + after.detailMessage());
            } else {
                reply.accept("WireGuard reloaded: " + formatDetailedStatus(after));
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
