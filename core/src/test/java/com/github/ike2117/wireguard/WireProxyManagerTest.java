package com.github.ike2117.wireguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WireProxyManagerTest {
    private static final String VALID_CONF = """
        [Interface]
        PrivateKey = cGxhaW50ZXh0X2Zha2VfcHJpdmF0ZV9rZXlfMzJiISE=
        Address = 10.66.66.2/32

        [Peer]
        PublicKey = cGxhaW50ZXh0X2Zha2VfcHVibGljX2tleV8zMmJhISE=
        Endpoint = 198.51.100.1:51820
        AllowedIPs = 10.66.66.0/24
        """;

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
    void placeholderConfigHaltsGracefullyWithoutCrashing() {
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
                () -> logger.infos.stream().anyMatch(l -> l.startsWith("[WireProxy] booting with args: -c "))
                    && logger.warns.contains("[WireProxy] stderr-notice"),
                3000
            );

            WireProxyStatus status = manager.status();
            assertTrue(status.pid() > 0);
            assertEquals(0, status.restartCount());

            manager.stop();
            assertEquals(WireProxyState.STOPPED, manager.state());
            // Ensure stop does not trigger watchdog restart
            Thread.sleep(150);
            assertEquals(WireProxyState.STOPPED, manager.state());
            assertEquals(0, manager.status().restartCount());
        }
    }

    @Test
    void watchdogRestartsUnexpectedExitWithBackoff() throws Exception {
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
    void redactsKeysEchoedByWireProxyAndLogsDebugOutputAsInfo() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        RecordingLogger logger = new RecordingLogger();
        String script = """
            #!/bin/sh
            echo "2026/01/01 00:00:00 invalid base64 string: SUPERSECRET" >&2
            echo "key-value delimiter not found: PresharedKey SUPERSECRET" >&2
            echo "DEBUG: handshake" >&2
            exec sleep 30
            """;
        try (WireProxyManager manager = scriptManager(script, logger, Map.of(), Duration.ofSeconds(2))) {
            manager.start();
            waitUntil(() -> logger.infos.contains("[WireProxy] DEBUG: handshake"), 3000);
            assertTrue(logger.warns.contains("[WireProxy] 2026/01/01 00:00:00 invalid base64 string: [REDACTED]"));
            assertFalse((logger.warns.toString() + logger.infos).contains("SUPERSECRET"));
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
    void uncheckedStartupFailureEndsInFailedStateAndCanBeRetried() throws Exception {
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
            manager.start();
            assertEquals(2, logger.errors.size());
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
