package com.github.ike2117.wireguard.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.TunnelRtt;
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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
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

            assertEquals(List.of("start", "stop", "restart", "status", "reload", "rtt"), handler.tabComplete(new String[0]));
            assertEquals(List.of("start", "stop", "status"), handler.tabComplete(new String[] { "st" }));
            assertEquals(List.of("restart", "reload"), handler.tabComplete(new String[] { "re" }));
            assertEquals(List.of(), handler.tabComplete(new String[] { "status", "extra" }));

            List<String> replies = new ArrayList<>();
            handler.execute(new String[] { "unknown" }, replies::add);
            assertEquals(
                List.of("Usage: /wireguard <command>", "  start, stop, restart, status, reload, rtt"), replies);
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
            assertTrue(startReplies.stream().anyMatch(m -> m.contains("not configured")));

            List<String> reloadReplies = new ArrayList<>();
            handler.execute(new String[] { "reload" }, reloadReplies::add);
            assertEquals(WireProxyState.UNCONFIGURED, manager.state());
            assertTrue(reloadReplies.stream().anyMatch(m -> m.contains("not configured")));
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

            // status never leaks the secret key
            List<String> replies = new ArrayList<>();
            handler.execute(new String[] { "status" }, replies::add);
            String publicKey = Files.readString(tempDir.resolve("wireguard.pub")).strip();
            assertEquals("WireGuard (test-cmd): running", replies.get(0));
            // The fake binary never answers, and nothing waits for it.
            assertTrue(replies.get(1).startsWith("  Process: PID " + firstPid + ", up "), replies.toString());
            assertEquals(List.of("  Public key:", publicKey, "Tunnel: checking..."), replies.subList(2, replies.size()));
            assertFalse(replies.toString().contains(SECRET_KEY));

            // duplicate start reports already active
            replies.clear();
            handler.execute(new String[] { "start" }, replies::add);
            assertTrue(replies.get(0).contains("already running"));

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
            assertTrue(replies.stream().anyMatch(m -> m.contains("not configured")));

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
    void responseIsTrueEvenIfTheLastReplyComesJustBeforeTheEnd() {
        List<String> responses = new ArrayList<>();
        List<String> log = new ArrayList<>();
        CompletableFuture<Void> end = new CompletableFuture<>();
        SingleResponse.run(responses::add, log::add, reply -> {
            reply.accept("WireGuard is already stopped.");
            return end; // A worker completes it a moment after the reply.
        });
        end.complete(null);
        assertEquals(List.of("WireGuard is already stopped.\n" + SingleResponse.MAY_CONTINUE), responses);
        assertFalse(responses.get(0).toLowerCase().contains("not finished"), responses.get(0));
        assertEquals(List.of(), log);

        responses.clear();
        SingleResponse.run(responses::add, log::add, reply -> {
            reply.accept("WireGuard is already stopped.");
            return end;
        });
        assertEquals(List.of("WireGuard is already stopped."), responses);
    }

    private static TunnelRtt rtt(TunnelRtt.Kind kind, String peer, long ageSeconds) {
        return new TunnelRtt(kind, peer, "", "", System.nanoTime() - TimeUnit.SECONDS.toNanos(ageSeconds));
    }

    @Test
    void tunnelIsOnlyCalledConnectedIfThePeerAnsweredNow() {
        TunnelRtt ping = rtt(TunnelRtt.Kind.PING, "peer(a)", 0);
        TunnelRtt handshake = rtt(TunnelRtt.Kind.HANDSHAKE, "peer(b)", 9);
        TunnelRtt silent = rtt(TunnelRtt.Kind.UNREACHABLE, "peer(c)", 0);
        TunnelRtt own = rtt(TunnelRtt.Kind.IGNORED, "peer(f)", 0);
        assertEquals(
            List.of("Tunnel: peer has this server's own key"), WireGuardCommandHandler.formatTunnel(List.of(own)));
        assertEquals(
            List.of("Tunnel: 1 of 3 peers connected", "  peer(c): is not replying", "  peer(f): has this server's own key"),
            WireGuardCommandHandler.formatTunnel(List.of(ping, silent, own)));
        TunnelRtt past = rtt(TunnelRtt.Kind.ESTIMATE, "peer(d)", 5);
        TunnelRtt longPast = rtt(TunnelRtt.Kind.ESTIMATE, "peer(e)", 11_650);
        assertEquals(List.of("Tunnel: connected"), WireGuardCommandHandler.formatTunnel(List.of(ping)));
        assertEquals(List.of("Tunnel: connected"), WireGuardCommandHandler.formatTunnel(List.of(handshake)));
        assertEquals(
            List.of("Tunnel: connected (2 peers)"), WireGuardCommandHandler.formatTunnel(List.of(ping, handshake)));
        assertEquals(List.of("Tunnel: peer is not replying"), WireGuardCommandHandler.formatTunnel(List.of(silent)));
        assertEquals(
            List.of("Tunnel: 1 of 2 peers connected", "  peer(c): is not replying"),
            WireGuardCommandHandler.formatTunnel(List.of(ping, silent)));
        assertEquals(
            List.of("Tunnel: no live check", "  last handshake 5s ago"),
            WireGuardCommandHandler.formatTunnel(List.of(past)));
        assertEquals(
            List.of("Tunnel: no live check", "  peer(d): last handshake 5s ago", "  peer(e): last handshake 3h 14m ago"),
            WireGuardCommandHandler.formatTunnel(List.of(past, longPast)));
    }

    @Test
    void statusAndRttReportWhatWireproxyMeasures() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX /bin/sh");
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), VALID_CONF);
        Path answer = tempDir.resolve("answer");
        byte[] binary = """
            #!/bin/sh
            while read -r id; do
              while [ ! -e '%s' ]; do sleep 0.02; done
              echo "rtt $id icmp peer(a) 10.10.0.1 2.8 3.0 3.2"
              echo "rtt $id unreachable peer(b)"
              echo "rtt $id done"
            done
            """.formatted(answer).getBytes(StandardCharsets.UTF_8);
        WireGuardPlatform p = platform(tempDir);
        try (WireProxyManager manager = new WireProxyManager(
            p,
            new BinaryExtractor(r -> r.endsWith(".sha256") ? null : new ByteArrayInputStream(binary)),
            new WireProxyConfigManager(Map.of()),
            HostPlatform.detect(),
            Map.of(),
            List.of(Duration.ofMillis(50)),
            Duration.ofSeconds(10),
            Duration.ofSeconds(1)
        )) {
            WireGuardCommandHandler handler = new WireGuardCommandHandler(p, manager, Runnable::run);
            manager.start();
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);

            List<String> replies = new CopyOnWriteArrayList<>();
            handler.execute(new String[] { "status" }, replies::add);
            assertEquals("Tunnel: checking...", replies.get(replies.size() - 1));
            int before = replies.size();
            Files.createFile(answer);
            waitUntil(() -> replies.size() == before + 2, 5000);
            List<String> tunnel = List.of("Tunnel: 1 of 2 peers connected", "  peer(b): is not replying");
            assertEquals(tunnel, replies.subList(before, before + 2));

            // RCON cannot get this result later.
            Files.delete(answer);
            manager.reload();
            waitUntil(() -> manager.state() == WireProxyState.RUNNING, 3000);
            List<String> responses = new ArrayList<>();
            List<String> log = new CopyOnWriteArrayList<>();
            SingleResponse.run(responses::add, log::add, reply -> handler.execute(new String[] { "status" }, reply));
            assertEquals(1, responses.size());
            assertTrue(responses.get(0).startsWith("WireGuard (test-cmd): running\n  Process: PID "), responses.get(0));
            assertTrue(responses.get(0).endsWith("\nTunnel: checking...\n" + SingleResponse.MAY_CONTINUE), responses.get(0));
            Files.createFile(answer);
            waitUntil(() -> log.size() == 2, 5000);
            assertEquals(tunnel, log);
            SingleResponse.run(responses::add, log::add, reply -> handler.execute(new String[] { "status" }, reply));
            assertTrue(responses.get(1).endsWith("\n" + String.join("\n", tunnel)), responses.get(1));
            assertEquals(2, log.size());

            // The result is still recent, so there is nothing to wait for.
            replies.clear();
            handler.execute(new String[] { "status" }, replies::add);
            assertFalse(replies.contains("Tunnel: checking..."));
            assertEquals(tunnel, replies.subList(replies.size() - 2, replies.size()));

            replies.clear();
            handler.execute(new String[] { "rtt" }, replies::add);
            assertEquals(List.of(
                "Tunnel RTT (2 peers):",
                "  peer(a): 3.0 ms avg",
                "    2.8-3.2 ms, ping 10.10.0.1",
                "  peer(b): unreachable",
                "    no ping or handshake reply"
            ), replies);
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
        assertTrue(replies.stream().anyMatch(m -> m.equals("WireGuard stopped.")), replies.toString());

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
