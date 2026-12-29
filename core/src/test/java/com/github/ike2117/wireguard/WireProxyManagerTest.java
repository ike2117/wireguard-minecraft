package com.github.ike2117.wireguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
            sleep 30
            """.getBytes(StandardCharsets.UTF_8);

        RecordingLogger logger = new RecordingLogger();
        try (WireProxyManager manager = new WireProxyManager(
            platform(tempDir, logger),
            new BinaryExtractor(p -> new ByteArrayInputStream(fakeBinary)),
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
            new BinaryExtractor(p -> new ByteArrayInputStream(crashScript)),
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
            new BinaryExtractor(p -> new ByteArrayInputStream(stubbornScript)),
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
