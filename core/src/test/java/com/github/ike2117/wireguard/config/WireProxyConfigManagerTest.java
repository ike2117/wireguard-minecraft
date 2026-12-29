package com.github.ike2117.wireguard.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.binary.HostPlatform;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WireProxyConfigManagerTest {
    private static final String FAKE_PRIV_KEY = "cGxhaW50ZXh0X2Zha2VfcHJpdmF0ZV9rZXlfMzJiISE=";
    private static final String FAKE_PEER_PUB = "cGxhaW50ZXh0X2Zha2VfcHVibGljX2tleV8zMmJhISE=";
    private static final String FAKE_PSK = "cGxhaW50ZXh0X2Zha2VfcHNrX2tleV8zMmJ5dGVzISE=";

    @TempDir
    Path tempDir;

    private WireProxyConfigManager.ResolutionResult prepare(String conf, Map<String, String> env) throws Exception {
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);
        return new WireProxyConfigManager(env).prepareConfig(tempDir);
    }

    private static String validDevice(String privateKey, String publicKey) {
        return """
            [Interface]
            PrivateKey = %s
            Address = 10.66.66.2/32

            [Peer]
            PublicKey = %s
            Endpoint = 198.51.100.10:51820
            AllowedIPs = 10.66.66.0/24
            PersistentKeepalive = 25
            """.formatted(privateKey, publicKey);
    }

    @Test
    void firstRunGeneratesClientOnlyDefaultTemplateAndHaltsOnPlaceholders() throws Exception {
        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertFalse(result.configured());
        assertTrue(result.createdDefaultFile());
        assertFalse(result.temporaryRuntimeFile());
        assertNotNull(result.unconfiguredReason());
        assertTrue(result.unconfiguredReason().contains("PrivateKey"));

        Path conf = tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME);
        assertTrue(Files.isRegularFile(conf));
        String content = Files.readString(conf, StandardCharsets.UTF_8);
        assertTrue(content.contains("[Interface]"));
        assertTrue(content.contains("[Peer]"));
        assertTrue(content.contains("# [TCPClientTunnel]"));
        assertTrue(content.contains("# BindAddress = 127.0.0.1:25566"));
        assertTrue(content.contains("# Target = 10.66.66.1:25565"));
        assertTrue(content.contains("# [UDPProxyTunnel]"));
        // Default template must not include active or commented inbound server tunnels or RCON exposure
        assertFalse(content.contains("TCPServerTunnel]\n"));
        assertFalse(content.contains("# [TCPServerTunnel]"));
        assertFalse(content.contains("25575"));
    }

    @Test
    void alwaysWritesPrivateSnapshotEvenWithoutEnvOverridesAndIsolatesSubsequentEdits() throws Exception {
        String customConfig = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB) + """
            [TCPClientTunnel]
            BindAddress = 127.0.0.1:25566
            Target = 10.66.66.1:25565

            [UDPProxyTunnel]
            BindAddress = [::1]:24454
            Target = [fd00::1]:24454
            """;

        Path confFile = tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME);
        Files.writeString(confFile, customConfig, StandardCharsets.UTF_8);

        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertTrue(result.configured());
        assertTrue(result.temporaryRuntimeFile());
        assertNotNull(result.snapshotSha256());
        assertEquals(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME), result.effectiveConfigPath());
        assertEquals(customConfig, Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8));
        assertTrue(result.redactSecrets().contains(FAKE_PRIV_KEY));
        assertTrue(result.redactSecrets().contains(FAKE_PEER_PUB));

        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(result.effectiveConfigPath());
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }

        // Editing wireproxy.conf after prepareConfig must not alter the immutable snapshot
        Files.writeString(confFile, "[TCPServerTunnel]\nListenPort = 25565\nTarget = 127.0.0.1:25565\n");
        assertEquals(customConfig, Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8));
    }

    @Test
    void appliesEnvironmentOverridesForClientOnlyTunnelsAndRejectsNonLoopbackBind() throws Exception {
        Files.writeString(
            tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME),
            WireProxyConfigManager.defaultTemplate(),
            StandardCharsets.UTF_8
        );

        Map<String, String> validEnv = Map.of(
            WireProxyConfigManager.ENV_PRIVATE_KEY, FAKE_PRIV_KEY,
            WireProxyConfigManager.ENV_PEER_PUBLIC_KEY, FAKE_PEER_PUB,
            WireProxyConfigManager.ENV_PRESHARED_KEY, FAKE_PSK,
            WireProxyConfigManager.ENV_ENDPOINT, "203.0.113.5:51820",
            WireProxyConfigManager.ENV_ADDRESS, "10.99.0.5/32",
            WireProxyConfigManager.ENV_MTU, "1380",
            WireProxyConfigManager.ENV_KEEPALIVE, "20",
            WireProxyConfigManager.ENV_BIND_ADDRESS, "127.0.0.1:25566",
            WireProxyConfigManager.ENV_TARGET, "10.99.0.1:25565"
        );

        WireProxyConfigManager.ResolutionResult result = new WireProxyConfigManager(validEnv).prepareConfig(tempDir);
        assertTrue(result.configured());
        assertTrue(result.temporaryRuntimeFile());
        String resolved = Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8);
        assertTrue(resolved.contains("PrivateKey = " + FAKE_PRIV_KEY));
        assertTrue(resolved.contains("PublicKey = " + FAKE_PEER_PUB));
        assertTrue(resolved.contains("PresharedKey = " + FAKE_PSK));
        assertTrue(resolved.contains("Endpoint = 203.0.113.5:51820"));
        assertTrue(resolved.contains("MTU = 1380"));
        assertTrue(resolved.contains("PersistentKeepalive = 20"));
        assertTrue(resolved.contains("[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = 10.99.0.1:25565"));
        assertFalse(resolved.contains("[TCPServerTunnel]"));
        assertTrue(result.redactSecrets().contains(FAKE_PSK));

        // Non-loopback WG_BIND_ADDRESS must be rejected and never create an inbound tunnel
        Map<String, String> badEnv = Map.of(
            WireProxyConfigManager.ENV_PRIVATE_KEY, FAKE_PRIV_KEY,
            WireProxyConfigManager.ENV_PEER_PUBLIC_KEY, FAKE_PEER_PUB,
            WireProxyConfigManager.ENV_ENDPOINT, "203.0.113.5:51820",
            WireProxyConfigManager.ENV_BIND_ADDRESS, "0.0.0.0:25566",
            WireProxyConfigManager.ENV_TARGET, "10.99.0.1:25565"
        );
        WireProxyConfigManager.ResolutionResult rejected = new WireProxyConfigManager(badEnv).prepareConfig(tempDir);
        assertFalse(rejected.configured());
        assertTrue(rejected.unconfiguredReason().contains("loopback"));
        assertFalse(Files.exists(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME)));
    }

    @Test
    void rejectsAllInboundProxyAndUnknownSections() throws Exception {
        String base = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);

        String[] forbiddenSections = {
            "[TCPServerTunnel]\nListenPort = 25565\nTarget = 127.0.0.1:25565\n",
            "[UDPServerTunnel]\nBindAddress = 127.0.0.1:25565\nTarget = 127.0.0.1:25565\n",
            "[Socks5]\nBindAddress = 127.0.0.1:1080\n",
            "[http]\nBindAddress = 127.0.0.1:8080\n",
            "[SNI]\nBindAddress = 127.0.0.1:443\n",
            "[CustomUnknown]\nKey = Value\n"
        };

        for (String extra : forbiddenSections) {
            WireProxyConfigManager.ResolutionResult res = prepare(base + extra, Map.of());
            assertFalse(res.configured(), "Must reject section: " + extra);
            assertTrue(res.unconfiguredReason().contains("not allowed in client-only mode"), res.unconfiguredReason());
        }
    }

    @Test
    void rejectsFixedInterfaceListenPortAndInvalidMtuOrKeepalive() throws Exception {
        String withListenPort = """
            [Interface]
            PrivateKey = %s
            Address = 10.66.66.2/32
            ListenPort = 51820

            [Peer]
            PublicKey = %s
            Endpoint = 198.51.100.10:51820
            """.formatted(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        WireProxyConfigManager.ResolutionResult lp = prepare(withListenPort, Map.of());
        assertFalse(lp.configured());
        assertTrue(lp.unconfiguredReason().contains("ListenPort"));

        String badMtu = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB).replace("Address = 10.66.66.2/32", "MTU = 100");
        assertFalse(prepare(badMtu, Map.of()).configured());

        String badKeepalive = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB).replace("PersistentKeepalive = 25", "PersistentKeepalive = -5");
        assertFalse(prepare(badKeepalive, Map.of()).configured());
    }

    @Test
    void enforcesNumericLoopbackBindAddressAndNumericTargetOnClientTunnels() throws Exception {
        String base = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);

        // Valid numeric loopback binds
        assertTrue(prepare(base + "[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = 10.66.66.1:25565\n",
            Map.of()).configured());
        assertTrue(prepare(base + "[TCPClientTunnel]\nBindAddress = 127.42.0.9:25566\nTarget = 10.66.66.1:25565\n",
            Map.of()).configured());
        assertTrue(prepare(base + "[UDPProxyTunnel]\nBindAddress = [::1]:24454\nTarget = [fd00::1]:24454\n",
            Map.of()).configured());

        // Forbidden binds: wildcard, empty-host, LAN, hostname, env expansion
        String[] badBinds = {
            "0.0.0.0:25566",
            "[::]:25566",
            ":25566",
            "localhost:25566",
            "10.66.66.2:25566",
            "192.168.1.5:25566",
            "$MY_BIND"
        };
        for (String bind : badBinds) {
            WireProxyConfigManager.ResolutionResult res = prepare(
                base + "[TCPClientTunnel]\nBindAddress = " + bind + "\nTarget = 10.66.66.1:25565\n",
                Map.of("MY_BIND", "127.0.0.1:25566")
            );
            assertFalse(res.configured(), "Must reject non-numeric-loopback BindAddress: " + bind);
        }

        // Forbidden targets: hostname, missing port, env expansion
        for (String target : new String[] { "backend.internal:25565", "10.66.66.1", "$TARGET" }) {
            WireProxyConfigManager.ResolutionResult res = prepare(
                base + "[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = " + target + "\n",
                Map.of("TARGET", "10.66.66.1:25565")
            );
            assertFalse(res.configured(), "Must reject invalid Target: " + target);
        }
    }

    @Test
    void requiresValidPeerEndpointWithoutLeakingSecrets() throws Exception {
        String missingEndpoint = "[Interface]\nPrivateKey = " + FAKE_PRIV_KEY
            + "\n[Peer]\nPublicKey = " + FAKE_PEER_PUB + "\n";
        WireProxyConfigManager.ResolutionResult missing = prepare(missingEndpoint, Map.of());
        assertFalse(missing.configured());
        assertTrue(missing.unconfiguredReason().contains("Endpoint"));

        String exampleEndpoint = missingEndpoint + "Endpoint = wg.example.com:51820\n";
        WireProxyConfigManager.ResolutionResult example = prepare(exampleEndpoint, Map.of());
        assertFalse(example.configured());
        assertTrue(example.unconfiguredReason().contains("Endpoint"));
        assertFalse(example.unconfiguredReason().contains(FAKE_PRIV_KEY));

        String invalidEndpoint = missingEndpoint + "Endpoint = no-port-here\n";
        assertFalse(prepare(invalidEndpoint, Map.of()).configured());
    }

    @Test
    void acceptsSyntaxThatWireProxyAccepts() throws Exception {
        String conf = "\uFEFF[Interface] # home\r\nprivatekey: \"" + FAKE_PRIV_KEY + "\" ; inline\r\n"
            + "[PEER]\r\nPublicKey=" + FAKE_PEER_PUB + "\r\nEndpoint = vpn.myexample.com:51820\r\n";
        assertTrue(prepare(conf, Map.of()).configured());

        // Overrides must hit the commented header instead of appending a second [Interface].
        String resolved = Files.readString(
            prepare(conf, Map.of(WireProxyConfigManager.ENV_MTU, "1300")).effectiveConfigPath());
        assertEquals(1, resolved.split("(?i)\\[interface]", -1).length - 1);
        assertTrue(resolved.contains("MTU = 1300"));
    }

    @Test
    void haltsOnMalformedKeysInAnyPeerWithoutEchoingThem() throws Exception {
        String secondPeer = validDevice(FAKE_PRIV_KEY, "REPLACE_WITH_SERVER_PUBLIC_KEY")
            + "[Peer]\nPublicKey = " + FAKE_PEER_PUB + "\nEndpoint = 198.51.100.11:51820\n";
        assertFalse(prepare(secondPeer, Map.of()).configured());

        WireProxyConfigManager.ResolutionResult result =
            prepare(validDevice("!" + FAKE_PRIV_KEY, FAKE_PEER_PUB), Map.of());
        assertFalse(result.configured());
        assertTrue(result.unconfiguredReason().contains("PrivateKey"));
        assertFalse(result.unconfiguredReason().contains(FAKE_PRIV_KEY));

        assertFalse(prepare(
            validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB) + "PresharedKey = OPTIONAL_PRESHARED_KEY\n",
            Map.of()
        ).configured());
    }

    @Test
    void resolvesEnvironmentReferencesInKeys() throws Exception {
        String conf = validDevice("$MY_KEY", FAKE_PEER_PUB);
        assertFalse(prepare(conf, Map.of()).configured());
        WireProxyConfigManager.ResolutionResult ok = prepare(conf, Map.of("MY_KEY", FAKE_PRIV_KEY));
        assertTrue(ok.configured());
        assertTrue(ok.redactSecrets().contains(FAKE_PRIV_KEY));
    }

    @Test
    void confinesInlinesAndValidatesWgConfigInsideConfigDir() throws Exception {
        String conf = "WGConfig = wg0.conf\n[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = 10.66.66.1:25565\n";
        assertTrue(prepare(conf, Map.of()).unconfiguredReason().contains("not readable"));

        // Valid WGConfig inside configDir is inlined into the private snapshot
        Files.writeString(tempDir.resolve("wg0.conf"), validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB));
        WireProxyConfigManager.ResolutionResult ok = prepare(conf, Map.of());
        assertTrue(ok.configured());
        String snapshot = Files.readString(ok.effectiveConfigPath(), StandardCharsets.UTF_8);
        assertFalse(snapshot.contains("WGConfig"));
        assertTrue(snapshot.contains("PrivateKey = " + FAKE_PRIV_KEY));
        assertTrue(snapshot.contains("[TCPClientTunnel]"));

        // Env override on device fields cannot combine with WGConfig
        assertTrue(prepare(conf, Map.of(WireProxyConfigManager.ENV_PRIVATE_KEY, FAKE_PRIV_KEY))
            .unconfiguredReason().contains("WGConfig"));

        // Inbound section inside WGConfig is rejected
        Files.writeString(
            tempDir.resolve("wg0.conf"),
            validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB) + "[TCPServerTunnel]\nListenPort = 25565\nTarget = 127.0.0.1:25565\n"
        );
        assertFalse(prepare(conf, Map.of()).configured());

        // Path traversal and absolute paths in WGConfig are rejected
        Path parentDir = tempDir.getParent();
        Path outside = Files.createTempFile(parentDir, "outside-wg-", ".conf");
        try {
            Files.writeString(outside, validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB));
            assertFalse(prepare("WGConfig = ../" + outside.getFileName() + "\n", Map.of()).configured());
            assertFalse(prepare("WGConfig = " + outside.toAbsolutePath() + "\n", Map.of()).configured());

            // Symlinked WGConfig inside configDir is rejected
            if (HostPlatform.detect().isPosix()) {
                Path linked = tempDir.resolve("linked.conf");
                Files.createSymbolicLink(linked, outside);
                WireProxyConfigManager.ResolutionResult symRes = prepare("WGConfig = linked.conf\n", Map.of());
                assertFalse(symRes.configured());
                assertTrue(symRes.unconfiguredReason().contains("symbolic link"));
            }
        } finally {
            Files.deleteIfExists(outside);
        }
    }

    @Test
    void rejectsSymlinkedConfigAndRuntimeSnapshotFiles() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        Path outside = Files.createTempFile(tempDir.getParent(), "ext-conf-", ".conf");
        try {
            Files.writeString(outside, validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB));
            Path dir1 = tempDir.resolve("sym-conf");
            Files.createDirectories(dir1);
            Files.createSymbolicLink(dir1.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), outside);
            assertThrows(IOException.class, () -> new WireProxyConfigManager(Map.of()).prepareConfig(dir1));

            Path dir2 = tempDir.resolve("sym-runtime");
            Files.createDirectories(dir2);
            Files.writeString(dir2.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB));
            Files.createSymbolicLink(dir2.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME), outside);
            assertThrows(IOException.class, () -> new WireProxyConfigManager(Map.of()).prepareConfig(dir2));
        } finally {
            Files.deleteIfExists(outside);
        }
    }

    @Test
    void appliesTunnelOverridesToFirstClientTunnelOnly() throws Exception {
        String conf = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB) + """
            [TCPClientTunnel]
            # BindAddress = commented:1
            BindAddress = 127.0.0.1:25566
            Target = 10.0.0.1:25565
            [UDPProxyTunnel]
            BindAddress = 127.0.0.1:24454
            Target = 10.0.0.1:24454
            """;
        String resolved = Files.readString(prepare(conf, Map.of(
            WireProxyConfigManager.ENV_BIND_ADDRESS, "127.0.0.1:25599",
            WireProxyConfigManager.ENV_TARGET, "10.0.0.9:25565"
        )).effectiveConfigPath());
        assertTrue(resolved.endsWith("""
            [TCPClientTunnel]
            # BindAddress = commented:1
            BindAddress = 127.0.0.1:25599
            Target = 10.0.0.9:25565
            [UDPProxyTunnel]
            BindAddress = 127.0.0.1:24454
            Target = 10.0.0.1:24454
            """), resolved);
    }

    @Test
    void rejectsEnvironmentValuesThatCouldInjectConfigLines() {
        IOException e = assertThrows(IOException.class, () -> prepare(validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB),
            Map.of(WireProxyConfigManager.ENV_PRESHARED_KEY, FAKE_PSK + "\n[Socks5]")));
        assertFalse(e.getMessage().contains(FAKE_PSK));
    }

    @Test
    void replacesLooseExistingRuntimeFileInsteadOfWritingIntoIt() throws Exception {
        Path runtime = tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME);
        Files.writeString(runtime, "stale");
        Assumptions.assumeTrue(Files.getFileStore(tempDir).supportsFileAttributeView("posix"));
        Files.setPosixFilePermissions(runtime, PosixFilePermissions.fromString("rw-rw-rw-"));
        // A reader that opened the old, world-readable file must never see the new secrets.
        try (InputStream preOpened = Files.newInputStream(runtime)) {
            prepare(validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB), Map.of(WireProxyConfigManager.ENV_PRESHARED_KEY, FAKE_PSK));
            assertEquals("stale", new String(preOpened.readAllBytes(), StandardCharsets.UTF_8));
        }
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(runtime)));
        try (Stream<Path> files = Files.list(tempDir)) {
            assertTrue(files.noneMatch(f -> f.toString().endsWith(".tmp")));
        }
    }
}
