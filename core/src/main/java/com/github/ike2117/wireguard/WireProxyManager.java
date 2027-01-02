package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.binary.BinaryExtractor;
import com.github.ike2117.wireguard.binary.HostPlatform;
import com.github.ike2117.wireguard.binary.UdpServerTunnelProbe;
import com.github.ike2117.wireguard.config.WireProxyConfigManager;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Manages the full lifecycle of the userspace {@code wireproxy} subprocess:
 * binary extraction &amp; SHA-256 verification, config &amp; env var resolution into a
 * private {@code 0600} snapshot, asynchronous daemon stdout/stderr log forwarding with secret redaction,
 * exponential-backoff watchdog restarts (with binary and snapshot re-verification before every launch),
 * and confirmed graceful-to-forced teardown.
 *
 * <p>Performs zero privileged operations (never invokes {@code wg-quick}, {@code ip},
 * {@code iptables}, or {@code /dev/net/tun}) and never blocks Minecraft main/region threads.
 */
public final class WireProxyManager implements AutoCloseable {
    public static final String ENV_WIREPROXY_BIN = "WIREPROXY_BIN";
    /** {@code true} or {@code 1} shows the debug output of wireproxy. */
    public static final String ENV_DEBUG = "WG_DEBUG";
    public static final String LOG_PREFIX = "[WireProxy] ";

    public static final List<Duration> DEFAULT_BACKOFF_SCHEDULE = List.of(
        Duration.ofSeconds(3),
        Duration.ofSeconds(6),
        Duration.ofSeconds(15)
    );
    public static final Duration DEFAULT_STABLE_RESET_DURATION = Duration.ofSeconds(60);
    public static final Duration DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT = Duration.ofSeconds(3);
    private static final Duration FORCIBLE_SHUTDOWN_TIMEOUT = Duration.ofSeconds(2);

    /** Matches sensitive key assignments echoed in logs or config parse failures, even with a quoted key name. */
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
        "(?is)\\b(PrivateKey|PresharedKey)[\\s\\p{Z}\"'`]*[:=].*"
    );

    /**
     * Matches every go-ini v1.67.0 and wireproxy v1.1.3 parser error that echoes configuration text.
     * Everything after the phrase is dropped, since the echoed text may itself contain quotes or colons.
     * The last line holds phrases of other versions, kept as defense in depth.
     */
    private static final Pattern SECRET_ECHO = Pattern.compile(
        "(?is)(key-value delimiter not found|empty key name|missing closing key quote|unclosed section"
            + "|invalid base64 string|key should be 32 bytes|references unset environment variable"
            + "|unclosed quote|delimiter '[^']*' not found|section name not found|empty section name"
            + "|invalid section name|cannot parse line)[\\s:]*\\S.*"
    );

    /** Matches errors that echo a quoted or parenthesized value: go-ini lookups, strconv, net and net/netip. */
    private static final Pattern QUOTED_ECHO = Pattern.compile(
        "(?is)\\b(parsing|ParseAddr|ParsePrefix|ParseAddrPort|section|key)[\\s(]*\".*"
    );

    /** Matches Go's {@code net.AddrError}, whose echoed address precedes the description. */
    private static final Pattern ADDRESS_ECHO = Pattern.compile(
        "(?is)\\baddress .*: (missing port in address|too many colons in address|missing ']' in address"
            + "|unexpected '\\[' in address|unexpected ']' in address)"
    );

    private final WireGuardPlatform platform;
    private final BinaryExtractor binaryExtractor;
    private final WireProxyConfigManager configManager;
    private final HostPlatform explicitHostPlatform;
    private final Map<String, String> env;
    private final List<Duration> backoffSchedule;
    private final Duration stableResetDuration;
    private final Duration gracefulShutdownTimeout;
    private final Predicate<Process> forcibleTerminator;

    /**
     * One supervised run between {@code start()} and {@code stop()}. Each run owns its stop flag,
     * process handle, snapshot checksum, and redaction set so a watchdog that outlives its run can
     * neither revive itself nor touch the state of a newer one.
     */
    private static final class Session {
        boolean stopRequested;
        Process process;
        long startedNanos;
        Thread watchdog;
        boolean temporaryConfig;
        Path snapshotPath;
        String snapshotSha256;
        boolean usesUdpServerTunnel;
        /** Of the current process; {@code rtt} is {@code null} if its binary cannot measure. */
        WireProxyLog log;
        TunnelRttChannel rtt;
        Set<String> redactSecrets = Set.of();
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
    private volatile String activePublicKey;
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
        this(
            platform,
            binaryExtractor,
            configManager,
            explicitHostPlatform,
            env,
            backoffSchedule,
            stableResetDuration,
            gracefulShutdownTimeout,
            WireProxyManager::defaultForcibleTerminate
        );
    }

    /** Package-private constructor allowing deterministic tests of failed forcible termination. */
    WireProxyManager(
        WireGuardPlatform platform,
        BinaryExtractor binaryExtractor,
        WireProxyConfigManager configManager,
        HostPlatform explicitHostPlatform,
        Map<String, String> env,
        List<Duration> backoffSchedule,
        Duration stableResetDuration,
        Duration gracefulShutdownTimeout,
        Predicate<Process> forcibleTerminator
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
        this.forcibleTerminator = Objects.requireNonNull(forcibleTerminator, "forcibleTerminator");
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
                activePublicKey,
                lastExitCode,
                detailMessage
            );
        }
    }

    /**
     * Measures the round-trip time through the tunnel to every peer, without blocking. The result is for admins only.
     * It fails with a message for them if the tunnel is not running. The future can complete on any thread.
     */
    public CompletableFuture<List<TunnelRtt>> measureTunnelRtt() {
        TunnelRttChannel channel;
        WireProxyLog log;
        synchronized (stateLock) {
            if (state != WireProxyState.RUNNING || session == null || session.log == null) {
                return CompletableFuture.failedFuture(new IllegalStateException("WireGuard is " + state.label()));
            }
            channel = session.rtt;
            log = session.log;
        }
        if (channel != null) {
            return channel.measure();
        }
        List<TunnelRtt> handshakes = log.handshakeRtts();
        return handshakes.isEmpty()
            ? CompletableFuture.failedFuture(new IllegalStateException(
                "external wireproxy, no handshake timed yet"))
            : CompletableFuture.completedFuture(handshakes);
    }

    /**
     * Prepares configuration, verifies/extracts the {@code wireproxy} binary, and launches the daemon watchdog.
     *
     * <p>Never throws unchecked crashes into the Minecraft server lifecycle for configuration or extraction errors;
     * instead logs clear diagnostics and halts in {@link WireProxyState#UNCONFIGURED} or {@link WireProxyState#FAILED}.
     */
    public synchronized void start() {
        synchronized (stateLock) {
            if (closed
                || state == WireProxyState.STARTING
                || state == WireProxyState.RUNNING
                || state == WireProxyState.RESTARTING) {
                return;
            }
            if (session != null && session.process != null && session.process.isAlive()) {
                detailMessage = "Previous wireproxy subprocess (pid=" + session.process.pid()
                    + ") is still alive; refusing to start an overlapping process";
                state = WireProxyState.FAILED;
                platform.logger().error(detailMessage, null);
                return;
            }
        }
        if (!registerShutdownHook()) {
            return; // JVM is already shutting down; a process started now would be orphaned.
        }

        restartCount.set(0);
        lastExitCode = null;
        detailMessage = null;
        activeBinaryPath = null;
        activeConfigPath = null;
        activePublicKey = null;
        state = WireProxyState.STARTING;

        Path configDir = platform.configDirectory();
        try {
            launch(configDir);
        } catch (IOException | RuntimeException e) {
            WireProxyConfigManager.cleanupRuntimeConfig(configDir);
            activeBinaryPath = null;
            activeConfigPath = null;
            detailMessage = e.getMessage() != null ? e.getMessage() : e.toString();
            state = WireProxyState.FAILED;
            platform.logger().error("Cannot start wireproxy: " + detailMessage, e);
        }
    }

    private void launch(Path configDir) throws IOException {
        Path configFile = configDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME).toAbsolutePath();
        WireProxyConfigManager.ResolutionResult config = configManager.prepareConfig(configDir);
        activeConfigPath = config.effectiveConfigPath();
        activePublicKey = config.publicKey();

        if (config.createdDefaultFile()) {
            platform.logger().info("Generated default wireproxy configuration at " + configFile);
        }
        if (config.createdKey()) {
            platform.logger().info(
                "Generated a WireGuard key pair. The private key is in "
                    + configDir.resolve(WireProxyConfigManager.PRIVATE_KEY_FILE_NAME).toAbsolutePath()
                    + "; keep a backup and never share it"
            );
        }
        if (config.publicKey() != null) {
            platform.logger().info("WireGuard public key of this server (give this to the proxy): " + config.publicKey());
        }
        for (String warning : config.warnings()) {
            platform.logger().warn(warning);
        }
        if (!config.configured()) {
            activeBinaryPath = null;
            detailMessage = config.unconfiguredReason();
            state = WireProxyState.UNCONFIGURED;
            platform.logger().warn(
                "WireGuard tunnel halted (not configured): " + detailMessage + ". "
                    + (config.publicKey() == null
                        ? "Edit " + configFile + " or set WG_PRIVATE_KEY / WG_PEER_PUBLIC_KEY / WG_ENDPOINT environment"
                            + " variables."
                        : "Next steps: 1. On the proxy, add a [Peer] with PublicKey = " + config.publicKey()
                            + " 2. Put the proxy's own PublicKey and Endpoint into [Peer] of " + configFile
                            + " (or set WG_PEER_PUBLIC_KEY / WG_ENDPOINT) 3. Run /wireguard reload, or restart the server")
            );
            return;
        }

        Path binaryPath = resolveAndVerifyBinary(configDir, true);
        activeBinaryPath = binaryPath;

        Session run = new Session();
        run.temporaryConfig = config.temporaryRuntimeFile();
        run.snapshotPath = config.effectiveConfigPath();
        run.snapshotSha256 = config.snapshotSha256();
        run.redactSecrets = config.redactSecrets();
        run.usesUdpServerTunnel = config.usesUdpServerTunnel();
        run.watchdog = new Thread(
            () -> supervise(run, configDir),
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
        synchronized (stateLock) {
            if (session != null && session.process != null && session.process.isAlive()) {
                return; // Previous child is still alive; refuse to overlap.
            }
        }
        start();
    }

    /**
     * Gracefully terminates {@code wireproxy} (up to 3 seconds), escalating to {@code destroyForcibly()}
     * if it does not exit in time, confirms child exit, and cleans up the runtime configuration snapshot.
     *
     * <p>If the child process remains alive even after forcible termination, leaves the session attached,
     * sets state to {@link WireProxyState#FAILED}, and refuses overlapping launches until it exits.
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
                boolean terminated = terminateProcess(process);
                if (!terminated || process.isAlive()) {
                    long pid = process.pid();
                    String msg = "wireproxy subprocess (pid=" + pid
                        + ") remained alive after destroyForcibly(); refusing to mark STOPPED";
                    platform.logger().error(msg, null);
                    synchronized (stateLock) {
                        detailMessage = msg;
                        state = WireProxyState.FAILED;
                    }
                    return;
                }
            } else if (run.watchdog != null) {
                run.watchdog.interrupt(); // sleeping between restarts
            }
            if (run.watchdog != null) {
                joinQuietly(run.watchdog, gracefulShutdownTimeout.toMillis() + 2500L);
            }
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

    private Path resolveAndVerifyBinary(Path configDir, boolean logCached) throws IOException {
        if (usesExternalBinary()) {
            Path override = Path.of(env.get(ENV_WIREPROXY_BIN).trim());
            if (Files.isSymbolicLink(override)) {
                throw new IOException(
                    ENV_WIREPROXY_BIN + " must not be a symbolic link; set it to the real path of the binary: "
                        + override.toAbsolutePath()
                );
            }
            if (!Files.isRegularFile(override, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException(
                    ENV_WIREPROXY_BIN + " points to missing file: " + override.toAbsolutePath()
                );
            }
            HostPlatform host = (explicitHostPlatform != null) ? explicitHostPlatform : detectHostOrNull();
            if ((host == null || host.isPosix()) && !Files.isExecutable(override)) {
                throw new IOException(
                    ENV_WIREPROXY_BIN + " is not executable: " + override.toAbsolutePath()
                );
            }
            if (logCached) {
                platform.logger().info("Using external wireproxy binary from " + ENV_WIREPROXY_BIN + ": " + override);
            }
            return override;
        }

        HostPlatform host = (explicitHostPlatform != null) ? explicitHostPlatform : HostPlatform.detect();
        BinaryExtractor.ExtractionResult extraction = binaryExtractor.extractIfNeeded(configDir, host);
        if (extraction.extracted()) {
            platform.logger().info(
                "Extracted wireproxy (" + host.id() + ", sha256=" + extraction.sha256Hex().substring(0, 12)
                    + "...) to " + extraction.binaryPath().toAbsolutePath()
            );
        } else if (logCached) {
            platform.logger().info(
                "Verified cached wireproxy (" + host.id() + ", sha256=" + extraction.sha256Hex().substring(0, 12)
                    + "...) at " + extraction.binaryPath().toAbsolutePath()
            );
        }
        return extraction.binaryPath();
    }

    private boolean usesExternalBinary() {
        String customBin = env.get(ENV_WIREPROXY_BIN);
        return customBin != null && !customBin.isBlank();
    }

    private static HostPlatform detectHostOrNull() {
        try {
            return HostPlatform.detect();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void verifySnapshotIntegrity(Session run) throws IOException {
        Path snapshot = run.snapshotPath;
        if (snapshot == null || Files.isSymbolicLink(snapshot)
            || !Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Runtime wireproxy configuration snapshot is missing or invalid");
        }
        if (run.snapshotSha256 != null) {
            String currentSha = BinaryExtractor.sha256(snapshot);
            if (!run.snapshotSha256.equalsIgnoreCase(currentSha)) {
                throw new IOException("Runtime wireproxy configuration snapshot was modified unexpectedly");
            }
        }
    }

    private void supervise(Session run, Path configDir) {
        try {
            runWatchdogLoop(run, configDir);
        } catch (RuntimeException e) {
            platform.logger().error("wireproxy watchdog failed", e);
        } finally {
            Process leftover;
            synchronized (stateLock) {
                leftover = run.process;
                if (session == run && !run.stopRequested && state != WireProxyState.FAILED) {
                    // Interrupted or crashed without stop(): do not keep reporting a live tunnel.
                    detailMessage = "Watchdog terminated unexpectedly";
                    state = WireProxyState.FAILED;
                }
            }
            if (leftover != null && leftover.isAlive()) {
                forcibleTerminator.test(leftover);
            }
        }
    }

    private void runWatchdogLoop(Session run, Path configDir) {
        int backoffIndex = 0;

        while (true) {
            Path verifiedBinary;
            boolean measuresRtt;
            try {
                // Every run of the binary, for a check or the launch, can replace it, so verify it before each of them.
                UdpServerTunnelProbe.VerifiedBinary binary = () -> resolveAndVerifyBinary(configDir, false);
                measuresRtt = !usesExternalBinary() || TunnelRttChannel.isSupported(binary.verify());
                if (run.usesUdpServerTunnel && !UdpServerTunnelProbe.isSupported(binary, configDir)) {
                    throw new IOException(
                        "this wireproxy does not support [UDPServerTunnel] and would silently ignore it: " + binary.verify()
                            + ". Use the binary bundled in release JARs (unset " + ENV_WIREPROXY_BIN
                            + "), or remove the [UDPServerTunnel] sections"
                    );
                }
                verifiedBinary = binary.verify();
                activeBinaryPath = verifiedBinary;
                verifySnapshotIntegrity(run); // last, so that nothing slow comes between this and the launch
            } catch (InterruptedException e) {
                return; // stop() was called while the binary was checked.
            } catch (IOException | RuntimeException e) {
                String msg = "Pre-launch check failed: " + e.getMessage();
                platform.logger().error(msg, e);
                synchronized (stateLock) {
                    if (session == run && !run.stopRequested) {
                        detailMessage = msg;
                        state = WireProxyState.FAILED;
                    }
                }
                return;
            }

            List<String> command = new ArrayList<>(List.of(
                verifiedBinary.toAbsolutePath().toString(), "-c", run.snapshotPath.toAbsolutePath().toString()
            ));
            if (measuresRtt) {
                command.add(TunnelRttChannel.FLAG);
            }
            ProcessBuilder builder = new ProcessBuilder(command).directory(configDir.toFile());

            WireProxyLog log = new WireProxyLog(platform.logger(), isDebug());
            TunnelRttChannel rtt = null;
            Process proc = null;
            IOException launchFailure = null;
            synchronized (stateLock) {
                if (run.stopRequested) {
                    return;
                }
                // Spawned under the lock so stop() either prevents the launch or sees the process.
                try {
                    proc = builder.start();
                    rtt = measuresRtt ? new TunnelRttChannel(proc.getOutputStream()) : null;
                    run.process = proc;
                    run.log = log;
                    run.rtt = rtt;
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
                TunnelRttChannel channel = rtt;
                Thread stdoutPipe = startLogPipe(
                    proc.getInputStream(), "wireproxy-stdout-", run.redactSecrets,
                    channel == null ? line -> false : channel::accept, platform.logger()::info
                );
                Thread stderrPipe = startLogPipe(
                    proc.getErrorStream(), "wireproxy-stderr-", run.redactSecrets, line -> false, log::stderr
                );
                try {
                    exitCode = proc.waitFor();
                } catch (InterruptedException e) {
                    return; // supervise() disposes of the process if it is still alive.
                } finally {
                    if (channel != null) {
                        channel.close();
                    }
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

    private boolean isDebug() {
        String value = env.getOrDefault(ENV_DEBUG, "").trim();
        return value.equalsIgnoreCase("true") || value.equals("1");
    }

    /**
     * Attempts graceful {@code destroy()}, then escalates to {@code destroyForcibly()} and confirms
     * termination. Returns {@code true} iff the process is confirmed no longer alive.
     *
     * <p>Signals go through the {@link ProcessHandle}, because the methods of {@link Process} also close its streams,
     * which waits for a thread that is writing to a process that does not read.
     */
    private boolean terminateProcess(Process proc) {
        if (!proc.isAlive()) {
            return true;
        }
        platform.logger().info("Stopping wireproxy subprocess (pid=" + proc.pid() + ")...");
        proc.toHandle().destroy();
        try {
            boolean exited = proc.waitFor(Math.max(1L, gracefulShutdownTimeout.toMillis()), TimeUnit.MILLISECONDS);
            if (exited && !proc.isAlive()) {
                return true;
            }
            platform.logger().warn(
                "wireproxy (pid=" + proc.pid() + ") did not exit within "
                    + formatDuration(gracefulShutdownTimeout) + "; escalating to destroyForcibly()"
            );
            return forcibleTerminator.test(proc);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return forcibleTerminator.test(proc);
        }
    }

    private static boolean defaultForcibleTerminate(Process proc) {
        proc.toHandle().destroyForcibly();
        try {
            boolean exited = proc.waitFor(FORCIBLE_SHUTDOWN_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            return exited && !proc.isAlive();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return !proc.isAlive();
        }
    }

    private Thread startLogPipe(
        InputStream stream,
        String threadPrefix,
        Set<String> redactSecrets,
        Predicate<String> consumer,
        Consumer<String> sink
    ) {
        Thread thread = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!line.isEmpty() && !consumer.test(line)) {
                        sink.accept(LOG_PREFIX + redactLogLine(line, redactSecrets));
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

    static String redactLogLine(String line, Set<String> knownSecrets) {
        String sanitized = line;
        if (knownSecrets != null) {
            for (String secret : knownSecrets) {
                if (secret != null && !secret.isEmpty() && sanitized.contains(secret)) {
                    sanitized = sanitized.replace(secret, "[REDACTED]");
                }
            }
        }
        sanitized = SENSITIVE_ASSIGNMENT.matcher(sanitized).replaceAll("$1 = [REDACTED]");
        sanitized = SECRET_ECHO.matcher(sanitized).replaceFirst("$1: [REDACTED]");
        sanitized = QUOTED_ECHO.matcher(sanitized).replaceFirst("$1 [REDACTED]");
        sanitized = ADDRESS_ECHO.matcher(sanitized).replaceFirst("address [REDACTED]: $1");
        return sanitized;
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
