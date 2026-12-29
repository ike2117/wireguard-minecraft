package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.binary.BinaryExtractor;
import com.github.ike2117.wireguard.binary.HostPlatform;
import com.github.ike2117.wireguard.config.WireProxyConfigManager;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Manages the full lifecycle of the userspace {@code wireproxy} subprocess:
 * binary extraction &amp; SHA-256 verification, configuration &amp; env var resolution,
 * asynchronous daemon stdout/stderr log forwarding prefixed with {@code [WireProxy]},
 * exponential-backoff watchdog restarts, and graceful-to-forced teardown.
 *
 * <p>Performs zero privileged operations (never invokes {@code wg-quick}, {@code ip},
 * {@code iptables}, or {@code /dev/net/tun}) and never blocks Minecraft main/region threads.
 */
public final class WireProxyManager implements AutoCloseable {
    public static final String ENV_WIREPROXY_BIN = "WIREPROXY_BIN";
    public static final String LOG_PREFIX = "[WireProxy] ";

    public static final List<Duration> DEFAULT_BACKOFF_SCHEDULE = List.of(
        Duration.ofSeconds(3),
        Duration.ofSeconds(6),
        Duration.ofSeconds(15)
    );
    public static final Duration DEFAULT_STABLE_RESET_DURATION = Duration.ofSeconds(60);
    public static final Duration DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT = Duration.ofSeconds(3);

    /** wireproxy and its INI parser echo the offending (possibly secret) value in these fatal errors. */
    private static final Pattern SECRET_ECHO = Pattern.compile(
        "(invalid base64 string: |key should be 32 bytes: |key-value delimiter not found: ).*"
    );

    private final WireGuardPlatform platform;
    private final BinaryExtractor binaryExtractor;
    private final WireProxyConfigManager configManager;
    private final HostPlatform explicitHostPlatform;
    private final Map<String, String> env;
    private final List<Duration> backoffSchedule;
    private final Duration stableResetDuration;
    private final Duration gracefulShutdownTimeout;

    /**
     * One supervised run between {@code start()} and {@code stop()}. Each run owns its stop flag and process, so a
     * watchdog that outlives its run can neither revive itself nor touch the state of a newer one.
     */
    private static final class Session {
        boolean stopRequested;
        Process process;
        long startedNanos;
        Thread watchdog;
        boolean temporaryConfig;
    }

    /** Guards {@link #session}, its fields and {@link #state}; never held while blocking. */
    private final Object stateLock = new Object();
    private final AtomicInteger restartCount = new AtomicInteger(0);

    private Session session;
    private Thread shutdownHook;
    private volatile WireProxyState state = WireProxyState.STOPPED;
    private volatile boolean closed;
    private volatile Path activeBinaryPath;
    private volatile Path activeConfigPath;
    private volatile Integer lastExitCode;
    private volatile String detailMessage;

    public WireProxyManager(WireGuardPlatform platform) {
        this(
            platform,
            new BinaryExtractor(),
            new WireProxyConfigManager(),
            null,
            System.getenv(),
            DEFAULT_BACKOFF_SCHEDULE,
            DEFAULT_STABLE_RESET_DURATION,
            DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT
        );
    }

    public WireProxyManager(
        WireGuardPlatform platform,
        BinaryExtractor binaryExtractor,
        WireProxyConfigManager configManager,
        HostPlatform explicitHostPlatform,
        Map<String, String> env,
        List<Duration> backoffSchedule,
        Duration stableResetDuration,
        Duration gracefulShutdownTimeout
    ) {
        this.platform = Objects.requireNonNull(platform, "platform");
        this.binaryExtractor = Objects.requireNonNull(binaryExtractor, "binaryExtractor");
        this.configManager = Objects.requireNonNull(configManager, "configManager");
        this.explicitHostPlatform = explicitHostPlatform;
        this.env = Objects.requireNonNull(env, "env");
        if (backoffSchedule == null || backoffSchedule.isEmpty()) {
            throw new IllegalArgumentException("backoffSchedule must not be empty");
        }
        this.backoffSchedule = List.copyOf(backoffSchedule);
        this.stableResetDuration = Objects.requireNonNull(stableResetDuration, "stableResetDuration");
        this.gracefulShutdownTimeout = Objects.requireNonNull(gracefulShutdownTimeout, "gracefulShutdownTimeout");
    }

    public WireProxyState state() {
        return state;
    }

    public WireProxyStatus status() {
        synchronized (stateLock) {
            long pid = -1L;
            long uptimeSeconds = 0L;
            if (session != null && session.process != null && session.process.isAlive()) {
                pid = session.process.pid();
                uptimeSeconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - session.startedNanos);
            }
            return new WireProxyStatus(
                state,
                pid,
                restartCount.get(),
                uptimeSeconds,
                activeBinaryPath,
                activeConfigPath,
                lastExitCode,
                detailMessage
            );
        }
    }

    /**
     * Prepares configuration, verifies/extracts the {@code wireproxy} binary, and launches the daemon watchdog.
     *
     * <p>Never throws unchecked crashes into the Minecraft server lifecycle for configuration or extraction errors;
     * instead logs clear diagnostics and halts in {@link WireProxyState#UNCONFIGURED} or {@link WireProxyState#FAILED}.
     */
    public synchronized void start() {
        if (closed
            || state == WireProxyState.STARTING
            || state == WireProxyState.RUNNING
            || state == WireProxyState.RESTARTING) {
            return;
        }
        if (!registerShutdownHook()) {
            return; // JVM is already shutting down; a process started now would be orphaned.
        }

        restartCount.set(0);
        lastExitCode = null;
        detailMessage = null;
        state = WireProxyState.STARTING;

        Path configDir = platform.configDirectory();
        try {
            launch(configDir);
        } catch (IOException | RuntimeException e) {
            WireProxyConfigManager.cleanupRuntimeConfig(configDir);
            detailMessage = e.getMessage() != null ? e.getMessage() : e.toString();
            state = WireProxyState.FAILED;
            platform.logger().error("Cannot start wireproxy: " + detailMessage, e);
        }
    }

    private void launch(Path configDir) throws IOException {
        Path configFile = configDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME).toAbsolutePath();
        WireProxyConfigManager.ResolutionResult config = configManager.prepareConfig(configDir);
        activeConfigPath = config.effectiveConfigPath();

        if (config.createdDefaultFile()) {
            platform.logger().info("Generated default wireproxy configuration at " + configFile);
        }
        for (String warning : config.warnings()) {
            platform.logger().warn(warning);
        }
        if (!config.configured()) {
            detailMessage = config.unconfiguredReason();
            state = WireProxyState.UNCONFIGURED;
            platform.logger().warn(
                "WireGuard tunnel halted (not configured): " + detailMessage + ". Edit " + configFile
                    + " or set WG_PRIVATE_KEY / WG_PEER_PUBLIC_KEY / WG_ENDPOINT environment variables."
            );
            return;
        }

        Path binaryPath = resolveBinary(configDir);
        activeBinaryPath = binaryPath;

        Session run = new Session();
        run.temporaryConfig = config.temporaryRuntimeFile();
        run.watchdog = new Thread(
            () -> supervise(run, configDir, binaryPath, config.effectiveConfigPath()),
            "wireguard-watchdog-" + platform.platformName()
        );
        run.watchdog.setDaemon(true);
        synchronized (stateLock) {
            session = run;
        }
        run.watchdog.start();
    }

    /**
     * Stops the subprocess and reloads configuration from disk/environment.
     */
    public synchronized void reload() {
        stop();
        start();
    }

    /**
     * Gracefully terminates {@code wireproxy} (up to 3 seconds), escalating to {@code destroyForcibly()}
     * if it does not exit in time, and cleans up any temporary runtime configuration file.
     */
    public synchronized void stop() {
        Session run;
        Process process = null;
        synchronized (stateLock) {
            run = session;
            if (run != null) {
                run.stopRequested = true;
                process = run.process;
                state = WireProxyState.STOPPING;
            }
        }

        if (run != null) {
            if (process != null) {
                terminateProcess(process); // its exit wakes the watchdog
            } else {
                run.watchdog.interrupt(); // sleeping between restarts
            }
            joinQuietly(run.watchdog, gracefulShutdownTimeout.toMillis() + 2500L);
            if (run.temporaryConfig) {
                WireProxyConfigManager.cleanupRuntimeConfig(platform.configDirectory());
            }
        }

        synchronized (stateLock) {
            session = null;
            detailMessage = null;
            state = WireProxyState.STOPPED;
        }
    }

    /**
     * Stops the subprocess for good: any later {@code start()}, including one already queued, is ignored.
     */
    @Override
    public void close() {
        closed = true;
        synchronized (this) {
            stop();
            if (shutdownHook != null) {
                try {
                    Runtime.getRuntime().removeShutdownHook(shutdownHook);
                } catch (IllegalStateException ignored) {
                    // JVM is already shutting down.
                }
                shutdownHook = null;
            }
        }
    }

    private Path resolveBinary(Path configDir) throws IOException {
        String customBin = env.get(ENV_WIREPROXY_BIN);
        if (customBin != null && !customBin.isBlank()) {
            Path override = Path.of(customBin.trim());
            if (!Files.isRegularFile(override)) {
                throw new IOException(
                    ENV_WIREPROXY_BIN + " points to missing file: " + override.toAbsolutePath()
                );
            }
            platform.logger().info("Using external wireproxy binary from " + ENV_WIREPROXY_BIN + ": " + override);
            return override;
        }

        HostPlatform host = (explicitHostPlatform != null) ? explicitHostPlatform : HostPlatform.detect();
        BinaryExtractor.ExtractionResult extraction = binaryExtractor.extractIfNeeded(configDir, host);
        if (extraction.extracted()) {
            platform.logger().info(
                "Extracted wireproxy (" + host.id() + ", sha256=" + extraction.sha256Hex().substring(0, 12)
                    + "...) to " + extraction.binaryPath().toAbsolutePath()
            );
        } else {
            platform.logger().info(
                "Verified cached wireproxy (" + host.id() + ", sha256=" + extraction.sha256Hex().substring(0, 12)
                    + "...) at " + extraction.binaryPath().toAbsolutePath()
            );
        }
        return extraction.binaryPath();
    }

    private void supervise(Session run, Path configDir, Path binaryPath, Path configPath) {
        try {
            runWatchdogLoop(run, configDir, binaryPath, configPath);
        } catch (RuntimeException e) {
            platform.logger().error("wireproxy watchdog failed", e);
        } finally {
            Process leftover;
            synchronized (stateLock) {
                leftover = run.process;
                if (session == run && !run.stopRequested) {
                    // Interrupted or crashed without stop(): do not keep reporting a live tunnel.
                    detailMessage = "Watchdog terminated unexpectedly";
                    state = WireProxyState.FAILED;
                }
            }
            if (leftover != null) {
                leftover.destroyForcibly();
            }
        }
    }

    private void runWatchdogLoop(Session run, Path configDir, Path binaryPath, Path configPath) {
        ProcessBuilder builder = new ProcessBuilder(
            binaryPath.toAbsolutePath().toString(),
            "-c",
            configPath.toAbsolutePath().toString()
        ).directory(configDir.toFile());
        int backoffIndex = 0;

        while (true) {
            Process proc = null;
            IOException launchFailure = null;
            synchronized (stateLock) {
                if (run.stopRequested) {
                    return;
                }
                // Spawned under the lock so stop() either prevents the launch or sees the process.
                try {
                    proc = builder.start();
                    run.process = proc;
                    run.startedNanos = System.nanoTime();
                    detailMessage = null;
                    state = WireProxyState.RUNNING;
                } catch (IOException e) {
                    launchFailure = e;
                }
            }
            if (launchFailure != null) {
                platform.logger().error("Failed to launch wireproxy: " + launchFailure.getMessage(), launchFailure);
            }

            int exitCode = -1;
            if (proc != null) {
                platform.logger().info(
                    "Started wireproxy subprocess (pid=" + proc.pid() + ", platform=" + platform.platformName() + ")"
                );
                Thread stdoutPipe = startLogPipe(proc.getInputStream(), "wireproxy-stdout-", platform.logger()::info);
                Thread stderrPipe = startLogPipe(proc.getErrorStream(), "wireproxy-stderr-", this::logStderr);
                try {
                    exitCode = proc.waitFor();
                } catch (InterruptedException e) {
                    return; // supervise() disposes of the process if it is still alive.
                }
                joinQuietly(stdoutPipe, 500L);
                joinQuietly(stderrPipe, 500L);

                boolean stopping;
                synchronized (stateLock) {
                    run.process = null;
                    stopping = run.stopRequested;
                    if (session == run) {
                        lastExitCode = exitCode;
                    }
                }
                if (stopping) {
                    platform.logger().info("wireproxy subprocess stopped (exitCode=" + exitCode + ")");
                    return;
                }
                if (System.nanoTime() - run.startedNanos >= stableResetDuration.toNanos()) {
                    backoffIndex = 0;
                }
            }

            if (!sleepBackoff(run, backoffIndex, exitCode)) {
                return;
            }
            backoffIndex = Math.min(backoffIndex + 1, backoffSchedule.size() - 1);
        }
    }

    private boolean sleepBackoff(Session run, int backoffIndex, int exitCode) {
        Duration delay = backoffSchedule.get(backoffIndex);
        int attempt;
        synchronized (stateLock) {
            if (run.stopRequested) {
                return false;
            }
            attempt = restartCount.incrementAndGet();
            detailMessage = "Last exit code " + exitCode + "; restarting after " + delay.toMillis() + "ms";
            state = WireProxyState.RESTARTING;
        }
        platform.logger().warn(
            "wireproxy exited unexpectedly (exitCode=" + exitCode + "); restarting in "
                + formatDuration(delay) + " (restart #" + attempt + ")"
        );
        try {
            Thread.sleep(Math.max(1L, delay.toMillis()));
            return true;
        } catch (InterruptedException e) {
            return false;
        }
    }

    /** wireproxy writes everything, including verbose handshake tracing, to stderr. */
    private void logStderr(String line) {
        if (line.startsWith(LOG_PREFIX + "DEBUG: ")) {
            platform.logger().info(line);
        } else {
            platform.logger().warn(line);
        }
    }

    private void terminateProcess(Process proc) {
        if (!proc.isAlive()) {
            return;
        }
        platform.logger().info("Stopping wireproxy subprocess (pid=" + proc.pid() + ")...");
        proc.destroy();
        try {
            boolean exited = proc.waitFor(Math.max(1L, gracefulShutdownTimeout.toMillis()), TimeUnit.MILLISECONDS);
            if (!exited && proc.isAlive()) {
                platform.logger().warn(
                    "wireproxy (pid=" + proc.pid() + ") did not exit within "
                        + formatDuration(gracefulShutdownTimeout) + "; escalating to destroyForcibly()"
                );
                proc.destroyForcibly();
                proc.waitFor(2, TimeUnit.SECONDS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            proc.destroyForcibly();
        }
    }

    private Thread startLogPipe(InputStream stream, String threadPrefix, Consumer<String> sink) {
        Thread thread = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!line.isEmpty()) {
                        sink.accept(LOG_PREFIX + SECRET_ECHO.matcher(line).replaceFirst("$1[REDACTED]"));
                    }
                }
            } catch (IOException ignored) {
                // Stream closed during process shutdown.
            }
        }, threadPrefix + platform.platformName());
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void joinQuietly(Thread thread, long millis) {
        try {
            thread.join(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String formatDuration(Duration duration) {
        long ms = duration.toMillis();
        if (ms >= 1000L && ms % 1000L == 0L) {
            return (ms / 1000L) + "s";
        }
        return ms + "ms";
    }

    private boolean registerShutdownHook() {
        if (shutdownHook != null) {
            return true;
        }
        Thread hook = new Thread(this::close, "wireguard-shutdown-" + platform.platformName());
        try {
            Runtime.getRuntime().addShutdownHook(hook);
        } catch (IllegalStateException e) {
            return false;
        }
        shutdownHook = hook;
        return true;
    }
}
