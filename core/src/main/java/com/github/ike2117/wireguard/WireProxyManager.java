package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.binary.BinaryExtractor;
import com.github.ike2117.wireguard.binary.HostPlatform;
import com.github.ike2117.wireguard.binary.UnsupportedPlatformException;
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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Manages the full lifecycle of the userspace {@code wireproxy} subprocess:
 * binary extraction & SHA-256 verification, configuration & env var resolution,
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

    private final WireGuardPlatform platform;
    private final BinaryExtractor binaryExtractor;
    private final WireProxyConfigManager configManager;
    private final HostPlatform explicitHostPlatform;
    private final Map<String, String> env;
    private final List<Duration> backoffSchedule;
    private final Duration stableResetDuration;
    private final Duration gracefulShutdownTimeout;

    private final AtomicReference<WireProxyState> state = new AtomicReference<>(WireProxyState.STOPPED);
    private final AtomicBoolean stopRequested = new AtomicBoolean(false);
    private final AtomicBoolean shutdownHookRegistered = new AtomicBoolean(false);
    private final AtomicInteger restartCount = new AtomicInteger(0);

    private volatile Process activeProcess;
    private volatile Thread watchdogThread;
    private volatile Path activeBinaryPath;
    private volatile Path activeConfigPath;
    private volatile boolean activeRuntimeConfigTemp;
    private volatile long processStartedNanos;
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
        return state.get();
    }

    public WireProxyStatus status() {
        Process proc = this.activeProcess;
        long pid = -1L;
        long uptimeSeconds = 0L;
        if (proc != null && proc.isAlive()) {
            pid = proc.pid();
            long started = this.processStartedNanos;
            if (started > 0L) {
                uptimeSeconds = Math.max(0L, TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - started));
            }
        }
        return new WireProxyStatus(
            state.get(),
            pid,
            restartCount.get(),
            uptimeSeconds,
            activeBinaryPath,
            activeConfigPath,
            lastExitCode,
            detailMessage
        );
    }

    /**
     * Prepares configuration, verifies/extracts the {@code wireproxy} binary, and launches the daemon watchdog.
     *
     * <p>Never throws unchecked crashes into the Minecraft server lifecycle for configuration or extraction errors;
     * instead logs clear diagnostics and halts in {@link WireProxyState#UNCONFIGURED} or {@link WireProxyState#FAILED}.
     */
    public synchronized void start() {
        WireProxyState current = state.get();
        if (current == WireProxyState.STARTING
            || current == WireProxyState.RUNNING
            || current == WireProxyState.RESTARTING) {
            return;
        }

        registerShutdownHookOnce();
        stopRequested.set(false);
        restartCount.set(0);
        lastExitCode = null;
        detailMessage = null;
        state.set(WireProxyState.STARTING);

        Path configDir = platform.configDirectory();
        WireProxyConfigManager.ResolutionResult configResult;
        try {
            configResult = configManager.prepareConfig(configDir);
        } catch (IOException e) {
            detailMessage = "Failed to prepare wireproxy.conf: " + e.getMessage();
            platform.logger().error(detailMessage, e);
            state.set(WireProxyState.FAILED);
            return;
        }

        if (configResult.createdDefaultFile()) {
            platform.logger().info(
                "Generated default wireproxy configuration at "
                    + configDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME).toAbsolutePath()
            );
        }

        if (!configResult.configured()) {
            activeConfigPath = configResult.effectiveConfigPath();
            activeRuntimeConfigTemp = false;
            detailMessage = configResult.unconfiguredReason();
            platform.logger().warn(
                "WireGuard tunnel halted (not configured): " + detailMessage
                    + ". Edit " + configDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME).toAbsolutePath()
                    + " or set WG_PRIVATE_KEY / WG_PEER_PUBLIC_KEY / WG_ENDPOINT environment variables."
            );
            state.set(WireProxyState.UNCONFIGURED);
            return;
        }

        Path binaryPath;
        try {
            binaryPath = resolveBinary(configDir);
        } catch (UnsupportedPlatformException | IOException e) {
            detailMessage = e.getMessage();
            platform.logger().error("Cannot start wireproxy binary: " + e.getMessage(), e);
            if (configResult.temporaryRuntimeFile()) {
                WireProxyConfigManager.cleanupRuntimeConfig(configDir);
            }
            state.set(WireProxyState.FAILED);
            return;
        }

        this.activeBinaryPath = binaryPath;
        this.activeConfigPath = configResult.effectiveConfigPath();
        this.activeRuntimeConfigTemp = configResult.temporaryRuntimeFile();

        Thread watchdog = new Thread(
            () -> runWatchdogLoop(configDir, binaryPath, configResult.effectiveConfigPath()),
            "wireguard-watchdog-" + platform.platformName()
        );
        watchdog.setDaemon(true);
        this.watchdogThread = watchdog;
        watchdog.start();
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
        WireProxyState current = state.get();
        if (current == WireProxyState.STOPPED && watchdogThread == null && activeProcess == null) {
            return;
        }

        stopRequested.set(true);
        state.set(WireProxyState.STOPPING);

        Process proc = this.activeProcess;
        if (proc != null) {
            terminateProcess(proc);
        }

        Thread watchdog = this.watchdogThread;
        if (watchdog != null && watchdog != Thread.currentThread()) {
            watchdog.interrupt();
            try {
                watchdog.join(Math.max(2000L, gracefulShutdownTimeout.toMillis() + 2500L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        this.activeProcess = null;
        this.watchdogThread = null;
        this.processStartedNanos = 0L;

        if (this.activeRuntimeConfigTemp) {
            WireProxyConfigManager.cleanupRuntimeConfig(platform.configDirectory());
            this.activeRuntimeConfigTemp = false;
        }

        state.set(WireProxyState.STOPPED);
    }

    @Override
    public void close() {
        stop();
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

    private void runWatchdogLoop(Path configDir, Path binaryPath, Path configPath) {
        int backoffIndex = 0;

        while (!stopRequested.get()) {
            Process proc;
            try {
                ProcessBuilder pb = new ProcessBuilder(
                    binaryPath.toAbsolutePath().toString(),
                    "-c",
                    configPath.toAbsolutePath().toString()
                );
                pb.directory(configDir.toFile());
                pb.redirectErrorStream(false);
                proc = pb.start();
            } catch (IOException e) {
                detailMessage = "Failed to launch wireproxy: " + e.getMessage();
                platform.logger().error(detailMessage, e);
                if (stopRequested.get()) {
                    break;
                }
                if (!sleepBackoff(backoffIndex, -1)) {
                    break;
                }
                backoffIndex = Math.min(backoffIndex + 1, backoffSchedule.size() - 1);
                continue;
            }

            long startedNanos = System.nanoTime();
            this.activeProcess = proc;
            this.processStartedNanos = startedNanos;
            this.detailMessage = null;
            state.set(WireProxyState.RUNNING);
            platform.logger().info(
                "Started wireproxy subprocess (pid=" + proc.pid() + ", platform=" + platform.platformName() + ")"
            );

            Thread stdoutPipe = startLogPipe(
                proc.getInputStream(),
                "wireproxy-stdout-" + platform.platformName(),
                line -> platform.logger().info(LOG_PREFIX + line)
            );
            Thread stderrPipe = startLogPipe(
                proc.getErrorStream(),
                "wireproxy-stderr-" + platform.platformName(),
                line -> platform.logger().warn(LOG_PREFIX + line)
            );

            int exitCode;
            try {
                exitCode = proc.waitFor();
            } catch (InterruptedException e) {
                if (!stopRequested.get()) {
                    Thread.currentThread().interrupt();
                }
                terminateProcess(proc);
                joinQuietly(stdoutPipe, 500L);
                joinQuietly(stderrPipe, 500L);
                break;
            }

            joinQuietly(stdoutPipe, 500L);
            joinQuietly(stderrPipe, 500L);
            this.activeProcess = null;
            this.processStartedNanos = 0L;
            this.lastExitCode = exitCode;

            if (stopRequested.get()) {
                platform.logger().info("wireproxy subprocess stopped (exitCode=" + exitCode + ")");
                break;
            }

            long ranNanos = System.nanoTime() - startedNanos;
            if (ranNanos >= stableResetDuration.toNanos()) {
                backoffIndex = 0;
            }

            if (!sleepBackoff(backoffIndex, exitCode)) {
                break;
            }
            backoffIndex = Math.min(backoffIndex + 1, backoffSchedule.size() - 1);
        }
    }

    private boolean sleepBackoff(int backoffIndex, int exitCode) {
        int attempt = restartCount.incrementAndGet();
        Duration delay = backoffSchedule.get(Math.min(backoffIndex, backoffSchedule.size() - 1));
        state.set(WireProxyState.RESTARTING);
        detailMessage = "Last exit code " + exitCode + "; restarting after " + delay.toMillis() + "ms";
        platform.logger().warn(
            "wireproxy exited unexpectedly (exitCode=" + exitCode + "); restarting in "
                + formatDuration(delay) + " (restart #" + attempt + ")"
        );
        try {
            Thread.sleep(Math.max(1L, delay.toMillis()));
            return !stopRequested.get();
        } catch (InterruptedException e) {
            return false;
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

    private static Thread startLogPipe(InputStream stream, String threadName, Consumer<String> lineConsumer) {
        Thread thread = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!line.isEmpty()) {
                        lineConsumer.accept(line);
                    }
                }
            } catch (IOException ignored) {
                // Stream closed during process shutdown.
            }
        }, threadName);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void joinQuietly(Thread thread, long millis) {
        if (thread == null) {
            return;
        }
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

    private void registerShutdownHookOnce() {
        if (shutdownHookRegistered.compareAndSet(false, true)) {
            Thread hook = new Thread(this::stop, "wireguard-shutdown-" + platform.platformName());
            try {
                Runtime.getRuntime().addShutdownHook(hook);
            } catch (IllegalStateException ignored) {
                // JVM is already shutting down.
            }
        }
    }
}
