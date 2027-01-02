package com.github.ike2117.wireguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.binary.BinaryExtractor;
import com.github.ike2117.wireguard.binary.HostPlatform;
import com.github.ike2117.wireguard.config.WireProxyConfigManager;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WireProxyManagerTest {
    private static final String PRIV_KEY = "cGxhaW50ZXh0X2Zha2VfcHJpdmF0ZV9rZXlfMzJiISE=";
    private static final String PEER_PUB = "cGxhaW50ZXh0X2Zha2VfcHVibGljX2tleV8zMmJhISE=";
    private static final String PSK_KEY = "cGxhaW50ZXh0X2Zha2VfcHNrX2tleV8zMmJ5dGVzISE=";

    private static final String VALID_CONF = """
        [Interface]
        PrivateKey = %s
        Address = 10.10.0.2/32

        [Peer]
        PublicKey = %s
        PresharedKey = %s
        Endpoint = 198.51.100.1:51820
        AllowedIPs = 10.10.0.1/32
        """.formatted(PRIV_KEY, PEER_PUB, PSK_KEY);

    @TempDir
    Path tempDir;

    private static final class RecordingLogger implements WireGuardLogger {
        final List<String> infos = new CopyOnWriteArrayList<>();
        final List<String> warns = new CopyOnWriteArrayList<>();
        final List<String> errors = new CopyOnWriteArrayList<>();

        @Override
        public void info(String message) {
            infos.add(message);
        }

        @Override
        public void warn(String message) {
            warns.add(message);
        }

        @Override
        public void error(String message, Throwable throwable) {
            errors.add(message);
        }
    }

    private WireGuardPlatform platform(Path dir, WireGuardLogger logger) {
        return new WireGuardPlatform() {
            @Override
            public String platformName() {
                return "test";
            }

            @Override
            public Path configDirectory() {
                return dir;
            }

            @Override
            public WireGuardLogger logger() {
                return logger;
            }
        };
    }

    @Test
    void placeholderConfigHaltsGracefullyWithoutCrashing() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> null),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            assertEquals(WireProxyState.UNCONFIGURED, manager.state());
            assertTrue(Files.exists(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME)));
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("not configured")));
            assertTrue(logger.errors.isEmpty());

            String privateKey = Files.readString(tempDir.resolve(WireProxyConfigManager.PRIVATE_KEY_FILE_NAME)).strip();
            String publicKey = Files.readString(tempDir.resolve("wireguard.pub")).strip();
            assertEquals(publicKey, manager.status().publicKey());
            assertTrue(logger.infos.stream().anyMatch(i -> i.contains("Generated a WireGuard key pair")));
            assertTrue(logger.infos.stream().anyMatch(i -> i.contains("public key") && i.contains(publicKey)));
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("Next steps") && w.contains(publicKey)));

            logger.infos.clear();
            manager.reload();
            assertEquals(publicKey, manager.status().publicKey());
            assertFalse(logger.infos.stream().anyMatch(i -> i.contains("Generated")));
            assertFalse((logger.infos + "" + logger.warns + manager.status()).contains(privateKey));
        }
    }

    @Test
    void pipesStdoutAndStderrWithPrefixAndStopsCleanly() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] fakeBinary = """
            #!/bin/sh
            echo "booting with args: $*"
            echo "stderr-notice" >&2
            exec sleep 30
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(fakeBinary)),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(100), Duration.ofMillis(200)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(2)
        )) {
            manager.start();
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);
            waitUntil(
                () -> logger.infos.stream().anyMatch(l -> l.startsWith("[WireProxy] booting with args: -c ")
                    && l.contains(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME))
                    && logger.warns.contains("[WireProxy] stderr-notice"),
                3000
            );

            WireProxyStatus status = manager.status();
            assertTrue(status.pid() > 0);
            assertEquals(0, status.restartCount());

            manager.stop();
            assertEquals(WireProxyState.STOPPED, manager.state());
            assertFalse(Files.exists(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME)));
            // Ensure stop does not trigger watchdog restart
            Thread.sleep(150);
            assertEquals(WireProxyState.STOPPED, manager.state());
            assertEquals(0, manager.status().restartCount());
        }
    }

    @Test
    void watchdogRestartsUnexpectedExitAndReverifiesBinaryAndSnapshot() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] crashScript = """
            #!/bin/sh
            echo "crash-run"
            exit 42
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(crashScript)),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50), Duration.ofMillis(100), Duration.ofMillis(150)),
            Duration.ofSeconds(60),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            waitUntil(() -> manager.status().restartCount() >= 2, 4000);
            assertEquals(42, manager.status().lastExitCode());
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("exited unexpectedly (exitCode=42)")));

            // Editing wireproxy.conf while running must not affect the running session's snapshot
            Files.writeString(
                tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME),
                "[TCPServerTunnel]\nListenPort = 25565\nTarget = 127.0.0.1:25565\n"
            );

            // Tampering with the runtime snapshot causes watchdog pre-launch verification to fail cleanly
            Files.writeString(
                tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME),
                "[TCPServerTunnel]\nListenPort = 25565\nTarget = 127.0.0.1:25565\n"
            );
            waitUntil(() -> manager.state() == WireProxyState.FAILED, 3000);
            assertTrue(manager.status().detailMessage().contains("modified unexpectedly"));

            manager.stop();
            assertEquals(WireProxyState.STOPPED, manager.state());
        }
    }

    @Test
    void escalatesToDestroyForciblyWhenProcessIgnoresSigterm() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] stubbornScript = """
            #!/bin/sh
            trap '' TERM
            echo "ignoring-term"
            while true; do sleep 1; done
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(stubbornScript)),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(60),
            Duration.ofMillis(250) // short timeout for fast test
        )) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[WireProxy] ignoring-term"), 3000);
            long pid = manager.status().pid();
            assertTrue(pid > 0);

            manager.stop();
            assertEquals(WireProxyState.STOPPED, manager.state());
            assertTrue(logger.warns.stream().anyMatch(w -> w.contains("destroyForcibly()")));
            assertFalse(ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false));
        }
    }

    @Test
    void failedTerminationReportsFailedAndPreventsOverlappingLaunch() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        byte[] stubbornScript = """
            #!/bin/sh
            trap '' TERM
            echo "still-alive"
            while true; do sleep 1; done
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        AtomicReference<Process> captured = new AtomicReference<>();
        WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(stubbornScript)),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(60),
            Duration.ofMillis(150),
            proc -> {
                captured.set(proc);
                return false; // Simulate child refusing to terminate even after destroyForcibly()
            }
        );

        try {
            manager.start();
            waitUntil(() -> logger.infos.contains("[WireProxy] still-alive"), 3000);
            long livePid = manager.status().pid();
            assertTrue(livePid > 0);

            manager.stop();
            assertEquals(WireProxyState.FAILED, manager.state());
            assertEquals(livePid, manager.status().pid());
            assertTrue(manager.status().detailMessage().contains("remained alive"));

            // Subsequent start/reload must refuse to launch an overlapping child while old child is alive
            manager.start();
            assertEquals(WireProxyState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("overlapping"));
            assertEquals(livePid, manager.status().pid());
        } finally {
            Process p = captured.get();
            if (p != null) {
                p.destroyForcibly();
                p.waitFor(2, TimeUnit.SECONDS);
            }
            manager.close();
        }
    }

    private WireProxyManager scriptManager(
        String script,
        WireGuardLogger logger,
        Map<String, String> env,
        Duration grace
    ) throws Exception {
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);
        byte[] binary = script.getBytes(StandardCharsets.UTF_8);
        return new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> p.endsWith(".sha256") ? null : new ByteArrayInputStream(binary)),
            new WireProxyConfigManager(env),
            HostPlatform.detect(),
            env,
            List.of(Duration.ofMillis(30)),
            Duration.ofSeconds(60),
            grace
        );
    }

    @Test
    void redactsGeneratedKeyInProcessOutput() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = "#!/bin/sh\necho \"value $(cat '" + tempDir.resolve("wireguard.key") + "') end\"\nexec sleep 30\n";
        try (WireProxyManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(2))) {
            Files.writeString(
                tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME),
                VALID_CONF.replace("PrivateKey = " + PRIV_KEY + "\n", "")
            );
            manager.start();
            waitUntil(() -> logger.infos.stream().anyMatch(i -> i.startsWith("[WireProxy] value")), 3000);
            assertTrue(logger.infos.contains("[WireProxy] value [REDACTED] end"), logger.infos.toString());
        }
    }

    @Test
    void redactsKnownSecretsSensitiveAssignmentsAndIniParseErrors() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            echo "2026/01/01 00:00:00 invalid base64 string: SUPERSECRET" >&2
            echo "key-value delimiter not found: PresharedKey SUPERSECRET" >&2
            echo "unclosed section: [Interface private=%s" >&2
            echo "echoed priv=%s psk=%s pub=%s" >&2
            echo "PrivateKey = arbitrary-leaked-token" >&2
            echo "PresharedKey: another-leaked-token" >&2
            echo "DEBUG: echoed priv=%s" >&2
            echo "DEBUG: handshake" >&2
            exec sleep 30
            """.formatted(PRIV_KEY, PRIV_KEY, PSK_KEY, PEER_PUB, PRIV_KEY);

        // With debug output, so that its redaction is covered as well.
        Map<String, String> env = Map.of(WireProxyManager.ENV_DEBUG, "true");
        try (WireProxyManager manager = scriptManager(script, logger, env, Duration.ofSeconds(2))) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[WireProxy] DEBUG: handshake"), 3000);
            String allLogs = logger.warns.toString() + logger.infos;
            assertFalse(allLogs.contains("SUPERSECRET"), allLogs);
            assertFalse(allLogs.contains(PRIV_KEY), allLogs);
            assertFalse(allLogs.contains(PSK_KEY), allLogs);
            assertFalse(allLogs.contains(PEER_PUB), allLogs);
            assertFalse(allLogs.contains("arbitrary-leaked-token"), allLogs);
            assertFalse(allLogs.contains("another-leaked-token"), allLogs);
            assertTrue(logger.warns.contains("[WireProxy] 2026/01/01 00:00:00 invalid base64 string: [REDACTED]"));
        }
    }

    @Test
    void hidesDebugLinesButReportsErrorsAndHandshakeChanges() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        String peer = "DEBUG: 2026/01/01 00:00:00 peer(AbCd\u2026WxYz) - ";
        String failed = peer + "Handshake did not complete after 5 seconds, retrying (try 2)";
        String completed = peer + "Received handshake response";
        List<String> lines = List.of(
            "DEBUG: 2026/01/01 00:00:00 UAPI: Updating private key",
            peer + "Sending keepalive packet",
            failed,
            failed,
            peer + "Handshake did not complete after 20 attempts, giving up",
            completed,
            completed,
            failed,
            completed,
            "ERROR: 2026/01/01 00:00:00 peer(AbCd\u2026WxYz) - Failed to send handshake initiation: no route",
            "ERROR: 2026/01/01 00:00:00 UDPServerTunnel to 127.0.0.1:1: dropping new sources: session limit reached",
            "2026/01/01 00:00:00 end"
        );
        Files.write(tempDir.resolve("lines"), lines, StandardCharsets.UTF_8);
        String script = "#!/bin/sh\ncat '" + tempDir.resolve("lines") + "' >&2\nexec sleep 30\n";

        for (String debug : new String[] { "", "false", "true", " TRUE ", "1" }) {
            boolean shown = !debug.isEmpty() && !debug.equals("false");
            RecordingLogger logger = new RecordingLogger();
            try (WireProxyManager manager =
                scriptManager(script, logger, Map.of(WireProxyManager.ENV_DEBUG, debug), Duration.ofSeconds(1))) {
                manager.start();
                waitUntil(() -> logger.warns.contains("[WireProxy] 2026/01/01 00:00:00 end"), 3000);
            }
            assertEquals(shown ? 9 : 0, logger.infos.stream().filter(line -> line.contains("DEBUG")).count());
            assertEquals(0, logger.warns.stream().filter(line -> line.contains("DEBUG")).count());
            assertEquals(2, logger.warns.stream().filter(line -> line.startsWith("[WireProxy] ERROR: ")).count());
            // Only changes count: failing, connected, failing, connected.
            assertEquals(2, logger.warns.stream().filter(line -> line.contains("handshake did not complete")).count());
            assertEquals(2, logger.infos.stream().filter(line -> line.contains("the tunnel is connected")).count());
        }
    }

    @Test
    void redactsEveryGoIniAndWireProxyErrorThatEchoesConfigText() {
        // Synthetic, malformed credentials that the exact-match redaction set cannot know about.
        String secret = "c3ludGhldGlj\"LWxl\u2028YWtlZA==";
        String[] messages = {
            "key-value delimiter not found: %s",
            "empty key name: = %s",
            "missing closing key quote: \"%s",
            "missing closing key quote from \"`%s\" to \"%s\"",
            "unclosed section: [%s",
            "section \"%s\" does not exist",
            "error when getting key of section \"%s\": key \"%s\" not exists",
            "strconv.ParseInt: parsing \"%s\": invalid syntax",
            "invalid base64 string: %s",
            "key should be 32 bytes: %s",
            "PrivateKey references unset environment variable $%s",
            "ParseAddr(\"%s\"): unable to parse IP",
            "netip.ParsePrefix(\"%s\"): no '/'",
            "address %s: missing port in address",
            "address %s: too many colons in address",
            "\"PrivateKey\" = %s",
            "PresharedKey\u00a0: %s",
            "unclosed quote: %s",
            "delimiter '=' not found: %s",
            "section name not found: %s",
            "empty section name: %s"
        };
        for (String message : messages) {
            String line = "[WireProxy] 2026/01/01 00:00:00 " + message.replace("%s", secret);
            String redacted = WireProxyManager.redactLogLine(line, Set.of());
            for (String part : secret.split("[\"\u2028]")) {
                assertFalse(redacted.contains(part), redacted);
            }
            assertTrue(redacted.startsWith("[WireProxy] 2026/01/01 00:00:00 "), redacted);
            assertTrue(redacted.contains("[REDACTED]"), redacted);
        }
        for (String harmless : new String[] {
            "empty section name",
            "error creating new key: empty key name",
            "DEBUG: peer(abcd) - Sending handshake initiation",
            "lookup vpn.test: no such host",
            "listen tcp 127.0.0.1:25566: bind: address already in use"
        }) {
            assertEquals(harmless, WireProxyManager.redactLogLine(harmless, Set.of()));
        }
    }

    @Test
    void rejectsSymlinkedWireProxyBin() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);
        Path link = Files.createSymbolicLink(tempDir.resolve("wireproxy-link"), Path.of("/bin/sh").toRealPath());
        Map<String, String> env = Map.of(WireProxyManager.ENV_WIREPROXY_BIN, link.toString());
        try (WireProxyManager manager = scriptManager("unused", new RecordingLogger(), env, Duration.ofSeconds(1))) {
            manager.start();
            assertEquals(WireProxyState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("symbolic link"), manager.status().detailMessage());
        }
    }

    @Test
    void nonExecutableWireProxyBinFailsFastAndClearsStaleMetadata() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX permissions");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);

        Path nonExec = tempDir.resolve("not-executable-wireproxy");
        Files.writeString(nonExec, "#!/bin/sh\necho hi\n");
        Files.setPosixFilePermissions(nonExec, PosixFilePermissions.fromString("rw-r--r--"));

        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> null),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(WireProxyManager.ENV_WIREPROXY_BIN, nonExec.toString()),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            assertEquals(WireProxyState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("not executable"));
            assertNull(manager.status().binaryPath());
            assertNull(manager.status().configPath());
            assertEquals(0, manager.status().restartCount());
        }
    }

    @Test
    void repeatedConcurrentLifecycleCallsLeaveNoProcessOrRuntimeConfigBehind() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        Map<String, String> env = Map.of(WireProxyConfigManager.ENV_MTU, "1380");
        WireProxyManager manager = scriptManager("#!/bin/sh\nexec sleep 30\n", logger, env, Duration.ofSeconds(2));

        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            Thread t = new Thread(() -> {
                for (int n = 0; n < 15; n++) {
                    manager.start();
                    manager.reload();
                    manager.stop();
                }
            });
            t.start();
            threads.add(t);
        }
        for (Thread t : threads) {
            t.join(30_000);
            assertFalse(t.isAlive());
        }

        assertEquals(WireProxyState.STOPPED, manager.state());
        assertFalse(Files.exists(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME)));
        for (String line : logger.infos) {
            if (line.startsWith("Started wireproxy subprocess (pid=")) {
                long pid = Long.parseLong(line.replaceAll("^.*pid=(\\d+).*$", "$1"));
                assertFalse(ProcessHandle.current().children().anyMatch(c -> c.pid() == pid && c.isAlive()), line);
            }
        }
        manager.close();
    }

    @Test
    void closePreventsAnyLaterStart() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        WireProxyManager manager = scriptManager("#!/bin/sh\nexec sleep 30\n", logger, Map.of(), Duration.ofSeconds(2));
        manager.start();
        waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);
        manager.close();
        manager.start();
        manager.reload();
        assertEquals(WireProxyState.STOPPED, manager.state());
        assertEquals(-1L, manager.status().pid());
    }

    @Test
    void stopWhileWaitingToRestartClearsStaleDetail() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        try (WireProxyManager manager = scriptManager(
            "#!/bin/sh\nexit 1\n", new RecordingLogger(), Map.of(), Duration.ofSeconds(1))) {
            manager.start();
            waitUntil(() -> manager.status().restartCount() >= 1, 3000);
            manager.stop();
            int restarts = manager.status().restartCount();
            Thread.sleep(150);
            assertEquals(restarts, manager.status().restartCount());
            assertEquals(WireProxyState.STOPPED, manager.state());
            assertNull(manager.status().detailMessage());
        }
    }

    @Test
    void uncheckedStartupFailureEndsInFailedStateClearsStaleMetadataAndCanBeRetried() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF, StandardCharsets.UTF_8);
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> null),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(WireProxyManager.ENV_WIREPROXY_BIN, "bad\0path"),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            manager.start();
            assertEquals(WireProxyState.FAILED, manager.state());
            assertNull(manager.status().binaryPath());
            assertNull(manager.status().configPath());
            manager.start();
            assertEquals(2, logger.errors.size());
        }
    }

    /** A fake wireproxy whose config test ({@code -n}) rejects an invalid ListenPort only if it knows the section. */
    private static String fakeWireProxy(boolean knowsUdpServerTunnel) {
        return """
            #!/bin/sh
            if [ "$1" = "-n" ]; then
              %s && grep -q 'ListenPort = invalid' "$3" && exit 1
              exit 0
            fi
            exec sleep 30
            """.formatted(knowsUdpServerTunnel);
    }

    @Test
    void refusesBinariesThatWouldIgnoreUdpServerTunnels() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        String udpConf = VALID_CONF + "[UDPServerTunnel]\nListenPort = 24454\nTarget = 127.0.0.1:24454\n";
        String tcpConf = VALID_CONF + "[TCPServerTunnel]\nListenPort = 25566\nTarget = 127.0.0.1:25566\n";

        record Case(String script, String conf, WireProxyState expected) {}
        for (Case c : List.of(
            new Case(fakeWireProxy(false), udpConf, WireProxyState.FAILED),
            new Case(fakeWireProxy(true), udpConf, WireProxyState.RUNNING),
            new Case(fakeWireProxy(false), tcpConf, WireProxyState.RUNNING),
            new Case("#!/bin/sh\nexit 1\n", udpConf, WireProxyState.FAILED)
        )) {
            RecordingLogger logger = new RecordingLogger();
            try (WireProxyManager manager = scriptManager(c.script(), logger, Map.of(), Duration.ofSeconds(1))) {
                Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), c.conf());
                manager.start();
                waitUntil(() -> manager.state() == c.expected(), 5000);
                assertEquals(c.expected() == WireProxyState.FAILED, manager.status().pid() == -1L);
                if (c.expected() == WireProxyState.FAILED) {
                    assertTrue(manager.status().detailMessage().contains("[UDPServerTunnel]"));
                    assertEquals(1, logger.errors.size());
                }
                assertTrue(logger.warns.stream().anyMatch(w -> w.startsWith("Inbound ports open")));
            }
            try (Stream<Path> files = Files.list(tempDir)) {
                assertTrue(files.noneMatch(f -> f.getFileName().toString().contains("probe")));
            }
        }
    }

    @Test
    void verifiesSnapshotAndBinaryAgainAfterTheUdpCheck() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        String udpConf = VALID_CONF + "[UDPServerTunnel]\nListenPort = 24454\nTarget = 127.0.0.1:24454\n";
        Path snapshot = tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME);
        Path launched = tempDir.resolve("launched");
        String script = """
            #!/bin/sh
            if [ "$1" = "-n" ]; then
              grep -q 'ListenPort = invalid' "$3" && exit 1
              %s
              exit 0
            fi
            echo original > '%s'
            exec sleep 30
            """;

        String changeSnapshot = "echo '# changed' >> '" + snapshot + "'";
        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager =
            scriptManager(script.formatted(changeSnapshot, launched), logger, Map.of(), Duration.ofSeconds(1))) {
            Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), udpConf);
            manager.start();
            waitUntil(() -> manager.state() != WireProxyState.STARTING, 5000);
            assertEquals(WireProxyState.FAILED, manager.state());
            assertTrue(manager.status().detailMessage().contains("modified unexpectedly"));
            assertFalse(Files.exists(launched));
        }

        // A bundled binary that was replaced during the check is restored before the launch.
        String replaceBinary = "printf '#!/bin/sh\\necho replaced > \"" + launched + "\"\\nexec sleep 30\\n' > \"$0.new\""
            + " && chmod 700 \"$0.new\" && mv \"$0.new\" \"$0\"";
        try (WireProxyManager manager =
            scriptManager(script.formatted(replaceBinary, launched), logger, Map.of(), Duration.ofSeconds(1))) {
            Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), udpConf);
            manager.start();
            waitUntil(() -> Files.exists(launched) && launched.toFile().length() > 0, 5000);
            assertEquals("original", Files.readString(launched).strip());
            assertEquals(WireProxyState.RUNNING, manager.state());
        }
    }

    private static List<TunnelRtt> await(CompletableFuture<List<TunnelRtt>> measurement) throws Exception {
        return measurement.get(5, TimeUnit.SECONDS);
    }

    private static String failure(CompletableFuture<List<TunnelRtt>> measurement) {
        return assertThrows(ExecutionException.class, () -> await(measurement)).getCause().getMessage();
    }

    @Test
    void measuresTunnelRttOverTheStdinOfWireproxy() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Path answer = tempDir.resolve("answer");
        String script = """
            #!/bin/sh
            [ "$3" = "--rtt-stdio" ] || exit 1
            echo "other output"
            while read -r id; do
              while [ ! -e '%s' ]; do sleep 0.02; done
              echo "rtt 999 unreachable peer(late)"
              echo "rtt $id icmp peer(AbCd\u2026WxYz) 10.10.0.1 17.04 18.26 20.5"
              echo "rtt $id handshake peer(EfGh\u2026StUv) 19.5 4.1"
              echo "rtt $id unreachable peer(IjKl\u2026OpQr)"
              echo "rtt $id done"
            done
            """.formatted(answer);
        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(1))) {
            assertEquals("WireGuard is stopped", failure(manager.measureTunnelRtt()));
            manager.start();
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);

            CompletableFuture<List<TunnelRtt>> first = manager.measureTunnelRtt();
            assertSame(first, manager.measureTunnelRtt(), "a running measurement is shared");
            assertFalse(first.isDone());
            Files.createFile(answer);
            assertEquals(List.of(
                "peer(AbCd\u2026WxYz) 18.3 ms avg | 17.0-20.5 ms, ping 10.10.0.1",
                "peer(EfGh\u2026StUv) 19.5 ms | handshake, 4s ago",
                "peer(IjKl\u2026OpQr) unreachable | no ping or handshake reply"
            ), await(first).stream().map(rtt -> rtt.peer() + " " + rtt.rtt() + " | " + rtt.detail()).toList());
            assertSame(first, manager.measureTunnelRtt(), "a recent result is reused");
            assertTrue(logger.infos.contains("[WireProxy] other output"));
            assertFalse(logger.infos.toString().contains("rtt 1"), logger.infos.toString());

            // A stop neither waits for a running measurement nor leaves it hanging.
            Files.delete(answer);
            manager.reload();
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);
            CompletableFuture<List<TunnelRtt>> interrupted = manager.measureTunnelRtt();
            assertFalse(interrupted.isDone(), "a new process has no old results");
            manager.stop();
            assertEquals("wireproxy stopped", failure(interrupted));
        }
    }

    @Test
    void externalBinaryWithoutRttSupportStartsNormallyAndReportsItsHandshakes() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Path binary = tempDir.resolve("external");
        Path answer = tempDir.resolve("answer");
        for (boolean supported : new boolean[] { false, true }) {
            Files.deleteIfExists(answer);
            // Like wireproxy, this exits with 0 after printing its usage.
            Files.writeString(binary, """
                #!/bin/sh
                if [ "$1" = "--help" ]; then echo "usage: [--silent] %s"; exit 0; fi
                echo "args: $*"
                peer="DEBUG: 2026/01/01 00:00:00 peer(AbCd\u2026WxYz) -"
                echo "$peer Received handshake response" >&2
                while [ ! -e '%s' ]; do sleep 0.02; done
                echo "$peer Sending handshake initiation" >&2
                sleep 0.2
                echo "$peer Received handshake response" >&2
                exec sleep 30
                """.formatted(supported ? "[--rtt-stdio]" : "", answer));
            Files.setPosixFilePermissions(binary, PosixFilePermissions.fromString("rwx------"));
            Map<String, String> env = Map.of(WireProxyManager.ENV_WIREPROXY_BIN, binary.toString());
            RecordingLogger logger = new RecordingLogger();
            try (WireProxyManager manager = scriptManager("unused", logger, env, Duration.ofSeconds(1))) {
                manager.start();
                waitUntil(() -> logger.infos.stream().anyMatch(i -> i.contains("args: ")), 5000);
                assertEquals(supported, logger.infos.stream().anyMatch(i -> i.contains("--rtt-stdio")));
                if (supported) {
                    continue;
                }
                // A response to a handshake that was not seen starting has no round-trip time.
                waitUntil(() -> logger.infos.stream().anyMatch(i -> i.contains("is connected")), 3000);
                assertTrue(failure(manager.measureTunnelRtt()).contains("no handshake timed yet"));
                Files.createFile(answer);
                waitUntil(() -> !manager.measureTunnelRtt().isCompletedExceptionally(), 3000);
                TunnelRtt rtt = await(manager.measureTunnelRtt()).get(0);
                assertEquals("peer(AbCd\u2026WxYz)", rtt.peer());
                assertEquals(TunnelRtt.Kind.ESTIMATE, rtt.kind());
                assertTrue(rtt.rtt().matches("~[23]\\d\\d\\.\\d ms \\(est\\.\\)"), rtt.rtt());
                assertTrue(rtt.detail().startsWith("log handshake"), rtt.detail());
            }
        }
    }

    @Test
    void checksExternalBinaryBeforeEveryRun() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        String udpConf = VALID_CONF + "[UDPServerTunnel]\nListenPort = 24454\nTarget = 127.0.0.1:24454\n";
        Path binary = tempDir.resolve("external");
        Path ran = tempDir.resolve("ran");
        Path other = tempDir.resolve("other");
        Files.writeString(other, "#!/bin/sh\necho x > '" + ran + "'\nexec sleep 30\n");
        Files.setPosixFilePermissions(other, PosixFilePermissions.fromString("rwx------"));
        // Replaces itself with a symbolic link, which is never accepted, when run with the given condition.
        String script = """
            #!/bin/sh
            if %s; then ln -sf '%s' "$0"; fi
            [ "$1" = "--help" ] && exit 0
            grep -q 'ListenPort = invalid' "$3" && exit 1
            [ "$1" = "-n" ] || exec sleep 30
            """;
        String help = "[ \"$1\" = --help ]";
        String firstUdpCheck = "[ \"$1\" = -n ] && grep -q 'ListenPort = invalid' \"$3\"";
        String secondUdpCheck = "[ \"$1\" = -n ] && ! grep -q 'ListenPort = invalid' \"$3\"";
        Map<String, String> env = Map.of(WireProxyManager.ENV_WIREPROXY_BIN, binary.toString());
        for (String[] c : new String[][] {
            { VALID_CONF, help }, { udpConf, help }, { udpConf, firstUdpCheck }, { udpConf, secondUdpCheck }
        }) {
            Files.deleteIfExists(binary);
            Files.writeString(binary, script.formatted(c[1], other));
            Files.setPosixFilePermissions(binary, PosixFilePermissions.fromString("rwx------"));
            try (WireProxyManager manager = scriptManager("unused", new RecordingLogger(), env, Duration.ofSeconds(1))) {
                Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), c[0]);
                manager.start();
                waitUntil(() -> manager.state() != WireProxyState.STARTING, 5000);
                assertEquals(WireProxyState.FAILED, manager.state(), c[1]);
                assertTrue(manager.status().detailMessage().contains("symbolic link"), manager.status().detailMessage());
                assertFalse(Files.exists(ran), c[1]);
            }
        }
    }

    @Test
    void stopsProcessThatIgnoresSigtermWhileItsStdinIsFull() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Path ready = tempDir.resolve("ready");
        // Fills its own stdin through /proc, so that the next request blocks its writer. The write blocks once the pipe
        // is full, whatever its capacity. TERM would not end it, since child processes inherit the trap.
        String script = """
            #!/bin/sh
            trap '' TERM
            timeout -s KILL 1 cat /dev/zero > /proc/$$/fd/0
            touch '%s'
            while :; do sleep 0.1; done
            """.formatted(ready);
        Assumptions.assumeTrue(Files.exists(Path.of("/proc/self/fd/0")), "Requires Linux /proc");
        WireProxyManager manager = scriptManager(script, new RecordingLogger(), Map.of(), Duration.ofMillis(200));
        try {
            manager.start();
            waitUntil(() -> Files.exists(ready), 10_000);
            ProcessHandle process = ProcessHandle.of(manager.status().pid()).orElseThrow();
            CompletableFuture<List<TunnelRtt>> measurement = manager.measureTunnelRtt();
            waitUntil(() -> Thread.getAllStackTraces().entrySet().stream().anyMatch(t ->
                t.getKey().getName().equals("wireguard-rtt-request")
                    && Stream.of(t.getValue()).anyMatch(frame -> frame.getMethodName().equals("writeBytes"))
            ), 5000);

            CompletableFuture<Void> stop = CompletableFuture.runAsync(manager::stop);
            try {
                stop.get(5, TimeUnit.SECONDS);
            } finally {
                process.destroyForcibly(); // also releases a stop() that hangs
            }
            assertEquals(WireProxyState.STOPPED, manager.state());
            assertEquals("wireproxy stopped", failure(measurement));
        } finally {
            manager.close();
        }
    }

    private static void waitUntil(BooleanSupplier condition, long timeoutMillis) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(20);
        }
        assertTrue(condition.getAsBoolean(), "Condition not satisfied within " + timeoutMillis + "ms");
    }
}
