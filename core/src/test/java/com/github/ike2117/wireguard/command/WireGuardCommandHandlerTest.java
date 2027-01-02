package com.github.ike2117.wireguard.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.WireProxyState;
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
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WireGuardCommandHandlerTest {
    private static final String SECRET_KEY = "c2VjcmV0X3ByaXZhdGVfa2V5X25ldmVyX2xvZ19pdCE=";
    private static final String VALID_CONF = """
        [Interface]
        PrivateKey = %s
        Address = 10.10.0.2/32

        [Peer]
        PublicKey = cGxhaW50ZXh0X2Zha2VfcHVibGljX2tleV8zMmJhISE=
        Endpoint = 198.51.100.1:51820
        """.formatted(SECRET_KEY);

    @TempDir
    Path tempDir;

    private WireGuardPlatform platform(Path dir) {
        return new WireGuardPlatform() {
            @Override
            public String platformName() {
                return "test-cmd";
            }

            @Override
            public Path configDirectory() {
                return dir;
            }

            @Override
            public WireGuardLogger logger() {
                return new WireGuardLogger() {
                    @Override
                    public void info(String message) {}

                    @Override
                    public void warn(String message) {}

                    @Override
                    public void error(String message, Throwable throwable) {}
                };
            }
        };
    }

    @Test
    void tabCompletionAndUsage() {
        WireGuardPlatform p = platform(tempDir);
        try (WireProxyManager manager = new WireProxyManager(
            p,
            new BinaryExtractor(r -> null),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            WireGuardCommandHandler handler = new WireGuardCommandHandler(p, manager, Runnable::run);

            assertEquals(List.of("start", "stop", "restart", "status", "reload"), handler.tabComplete(new String[0]));
            assertEquals(List.of("start", "stop", "status"), handler.tabComplete(new String[] { "st" }));
            assertEquals(List.of("restart", "reload"), handler.tabComplete(new String[] { "re" }));
            assertEquals(List.of(), handler.tabComplete(new String[] { "status", "extra" }));

            List<String> replies = new ArrayList<>();
            handler.execute(new String[] { "unknown" }, replies::add);
            assertEquals(List.of(WireGuardCommandHandler.USAGE), replies);
        }
    }

    @Test
    void placeholderConfigRejectedGracefullyOnStartAndReload() {
        WireGuardPlatform p = platform(tempDir);
        try (WireProxyManager manager = new WireProxyManager(
            p,
            new BinaryExtractor(r -> null),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            WireGuardCommandHandler handler = new WireGuardCommandHandler(p, manager, Runnable::run);

            List<String> startReplies = new ArrayList<>();
            handler.execute(new String[] { "start" }, startReplies::add);
            assertEquals(WireProxyState.UNCONFIGURED, manager.state());
            assertTrue(startReplies.stream().anyMatch(m -> m.contains("configuration incomplete")));

            List<String> reloadReplies = new ArrayList<>();
            handler.execute(new String[] { "reload" }, reloadReplies::add);
            assertEquals(WireProxyState.UNCONFIGURED, manager.state());
            assertTrue(reloadReplies.stream().anyMatch(m -> m.contains("halted gracefully")));
        }
    }

    @Test
    void fullCommandLifecycleStartStatusRestartReloadStopAndThrowingReplyIsolation() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Path confFile = tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME);
        Files.writeString(confFile, VALID_CONF, StandardCharsets.UTF_8);

        byte[] fakeBinary = """
            #!/bin/sh
            echo "ready"
            exec sleep 30
            """.getBytes(StandardCharsets.UTF_8);

        WireGuardPlatform p = platform(tempDir);
        try (WireProxyManager manager = new WireProxyManager(
            p,
            new BinaryExtractor(r -> r.endsWith(".sha256") ? null : new ByteArrayInputStream(fakeBinary)),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(2)
        )) {
            WireGuardCommandHandler handler = new WireGuardCommandHandler(p, manager, Runnable::run);

            // Throwing reply callback must never abort lifecycle operations
            handler.execute(new String[] { "start" }, msg -> {
                throw new RuntimeException("disconnected player");
            });
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);
            long firstPid = manager.status().pid();
            assertTrue(firstPid > 0);

            // status must include state=RUNNING with process-only note, pid, binary, config, and NEVER leak secret key
            List<String> replies = new ArrayList<>();
            handler.execute(new String[] { "status" }, replies::add);
            assertEquals(1, replies.size());
            String statusLine = replies.get(0);
            assertTrue(statusLine.contains("state=RUNNING"));
            assertTrue(statusLine.contains("handshake not verified"));
            assertTrue(statusLine.contains("pid=" + firstPid));
            assertTrue(statusLine.contains("binary="));
            assertTrue(statusLine.contains("config="));
            assertFalse(statusLine.contains(SECRET_KEY));
            String publicKey = Files.readString(tempDir.resolve("wireguard.pub")).strip();
            assertTrue(statusLine.contains("publicKey=" + publicKey), statusLine);

            // duplicate start reports already active
            replies.clear();
            handler.execute(new String[] { "start" }, replies::add);
            assertTrue(replies.get(0).contains("already active"));

            // restart spawns a fresh PID
            replies.clear();
            handler.execute(new String[] { "restart" }, replies::add);
            waitUntil(() -> manager.state() == WireProxyState.RUNNING && manager.status().pid() != firstPid, 3000);
            long secondPid = manager.status().pid();
            assertTrue(secondPid > 0);
            assertNotEquals(firstPid, secondPid);

            // reload after reverting to placeholder config halts cleanly without crashing
            Files.writeString(confFile, WireProxyConfigManager.defaultTemplate(), StandardCharsets.UTF_8);
            replies.clear();
            handler.execute(new String[] { "reload" }, replies::add);
            assertEquals(WireProxyState.UNCONFIGURED, manager.state());
            assertTrue(replies.stream().anyMatch(m -> m.contains("halted gracefully")));

            // Restore valid config, reload back to RUNNING, then stop cleanly even if reply throws
            Files.writeString(confFile, VALID_CONF, StandardCharsets.UTF_8);
            replies.clear();
            handler.execute(new String[] { "reload" }, replies::add);
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);

            handler.execute(new String[] { "stop" }, msg -> {
                throw new RuntimeException("disconnected player");
            });
            assertEquals(WireProxyState.STOPPED, manager.state());

            // Duplicate stop reports already stopped
            replies.clear();
            handler.execute(new String[] { "stop" }, replies::add);
            assertTrue(replies.get(0).contains("already stopped"));
        }
    }

    @Test
    void stopQueuedBehindPendingStartIsHonouredAndLateCommandsAreRejectedPolitely() throws Exception {
        WireGuardPlatform p = platform(tempDir);
        WireProxyManager manager = new WireProxyManager(
            p,
            new BinaryExtractor(r -> null),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.LINUX_AMD64,
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        );
        List<Runnable> queue = new ArrayList<>();
        WireGuardCommandHandler handler = new WireGuardCommandHandler(p, manager, queue::add);
        List<String> replies = new ArrayList<>();
        handler.execute(new String[] { "start" }, replies::add);
        handler.execute(new String[] { "stop" }, replies::add);
        queue.forEach(Runnable::run);
        assertEquals(WireProxyState.STOPPED, manager.state());
        assertTrue(replies.stream().anyMatch(m -> m.contains("stopped cleanly")), replies.toString());

        WireGuardCommandHandler closedHandler = new WireGuardCommandHandler(p, manager);
        closedHandler.close();
        replies.clear();
        closedHandler.execute(new String[] { "reload" }, replies::add);
        assertTrue(replies.get(replies.size() - 1).contains("shutting down"));
        manager.close();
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
