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
import java.util.List;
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
            Address = 10.10.0.2/32

            [Peer]
            PublicKey = %s
            Endpoint = 198.51.100.10:51820
            AllowedIPs = 10.10.0.1/32
            PersistentKeepalive = 25
            """.formatted(privateKey, publicKey);
    }

    @Test
    void firstRunGeneratesOutboundOnlyDefaultTemplateAndHaltsOnPlaceholders() throws Exception {
        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertFalse(result.configured());
        assertTrue(result.createdDefaultFile());
        assertFalse(result.temporaryRuntimeFile());
        assertNotNull(result.unconfiguredReason());
        assertTrue(result.unconfiguredReason().contains("[Peer] PublicKey"), result.unconfiguredReason());

        Path conf = tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME);
        assertTrue(Files.isRegularFile(conf));
        String content = Files.readString(conf, StandardCharsets.UTF_8);
        assertTrue(content.contains("[Interface]"));
        assertTrue(content.contains("[Peer]"));
        assertTrue(content.contains("\nAddress = 10.10.0.2/32\nMTU = 1420\n"));
        assertTrue(content.contains("\nAllowedIPs = 10.10.0.1/32\n"));
        assertTrue(content.contains("# [TCPClientTunnel]"));
        assertTrue(content.contains("# BindAddress = 127.0.0.1:25566"));
        assertTrue(content.contains("# Target = 10.10.0.1:25565"));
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
            Target = 10.10.0.1:25565

            [UDPProxyTunnel]
            BindAddress = [::1]:24454
            Target = [fd00::1]:24454
            """;

        Path confFile = tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME);
        Files.writeString(confFile, customConfig, StandardCharsets.UTF_8);

        String expectedSnapshot = """
            [Interface]
            PrivateKey = %s
            Address = 10.10.0.2/32

            [Peer]
            PublicKey = %s
            Endpoint = 198.51.100.10:51820
            AllowedIPs = 10.10.0.1/32
            PersistentKeepalive = 25

            [TCPClientTunnel]
            BindAddress = 127.0.0.1:25566
            Target = 10.10.0.1:25565

            [UDPProxyTunnel]
            BindAddress = [::1]:24454
            Target = [fd00::1]:24454
            """.formatted(FAKE_PRIV_KEY, FAKE_PEER_PUB);

        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertTrue(result.configured());
        assertTrue(result.temporaryRuntimeFile());
        assertNotNull(result.snapshotSha256());
        assertEquals(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME), result.effectiveConfigPath());
        assertEquals(expectedSnapshot, Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8));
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
        assertEquals(expectedSnapshot, Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8));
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
    void rejectsProxyAndUnknownSections() throws Exception {
        String base = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);

        String[] forbiddenSections = {
            "[Socks5]\nBindAddress = 127.0.0.1:1080\n",
            "[http]\nBindAddress = 127.0.0.1:8080\n",
            "[SNI]\nBindAddress = 127.0.0.1:443\n",
            "[STDIOTunnel]\nTarget = 127.0.0.1:22\n",
            "[Resolve]\nResolveStrategy = ipv4\n",
            "[CustomUnknown]\nKey = Value\n"
        };

        for (String extra : forbiddenSections) {
            WireProxyConfigManager.ResolutionResult res = prepare(base + extra, Map.of());
            assertFalse(res.configured(), "Must reject section: " + extra);
            assertTrue(res.unconfiguredReason().contains("that is not allowed"), res.unconfiguredReason());
        }
    }

    /** The backend side of mc-proxy, plus ports of two other mods. */
    private static final String SERVER_TUNNELS = """
        [TCPServerTunnel]
        ListenPort = 25566
        Target = 127.0.0.1:25566

        [TCPServerTunnel]
        ListenPort = 19132
        Target = 127.0.0.1:19132

        [UDPServerTunnel]
        ListenPort = 19132
        Target = 127.0.0.1:19132
        InactivityTimeout = 90

        [UDPServerTunnel]
        ListenPort = 24454
        Target = [::1]:24454
        InactivityTimeout = 60

        [TCPServerTunnel]
        ListenPort = 8100
        Target = 127.0.0.2:8123

        [UDPServerTunnel]
        ListenPort = 30000
        Target = 127.0.0.1:30001
        InactivityTimeout = 60
        """;

    private static String inboundDevice(String allowedIps) {
        return validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB).replace("AllowedIPs = 10.10.0.1/32\n", allowedIps) + "\n";
    }

    @Test
    void rendersAnyNumberOfServerTunnelsAndReportsTheOpenPorts() throws Exception {
        String device = inboundDevice("AllowedIPs = 10.10.0.1/32\n");
        WireProxyConfigManager.ResolutionResult result = prepare(device + SERVER_TUNNELS, Map.of());

        assertTrue(result.configured(), result.unconfiguredReason());
        assertTrue(result.usesUdpServerTunnel());
        assertEquals(device + SERVER_TUNNELS, Files.readString(result.effectiveConfigPath()));
        assertEquals(
            List.of("Inbound ports open to the addresses in [Peer] AllowedIPs: TCP 25566 -> 127.0.0.1:25566, "
                + "TCP 19132 -> 127.0.0.1:19132, UDP 19132 -> 127.0.0.1:19132, UDP 24454 -> [::1]:24454, "
                + "TCP 8100 -> 127.0.0.2:8123, UDP 30000 -> 127.0.0.1:30001"),
            result.warnings()
        );

        WireProxyConfigManager.ResolutionResult tcpOnly =
            prepare(device + "[TCPServerTunnel]\nListenPort = 1\nTarget = 127.0.0.1:1\n", Map.of());
        assertTrue(tcpOnly.configured());
        assertFalse(tcpOnly.usesUdpServerTunnel());
        assertTrue(prepare(device, Map.of()).warnings().isEmpty());
    }

    @Test
    void udpServerTunnelsAlwaysExpire() throws Exception {
        String udp = inboundDevice("AllowedIPs = 10.10.0.1/32\n")
            + "[UDPServerTunnel]\nListenPort = 24454\nTarget = 127.0.0.1:24454\n";
        assertTrue(Files.readString(prepare(udp, Map.of()).effectiveConfigPath()).endsWith("InactivityTimeout = 60\n"));
        assertTrue(prepare(udp + "InactivityTimeout = 86400\n", Map.of()).configured());
        for (String timeout : new String[] { "0", "-1", "86401", "never", "" }) {
            assertRejected(udp + "InactivityTimeout = " + timeout + "\n", "InactivityTimeout");
        }
    }

    @Test
    void serverTunnelsOnlyForwardFromValidPortsToNumericLoopback() throws Exception {
        String device = inboundDevice("AllowedIPs = 10.10.0.1/32\n");
        for (String section : new String[] { "[TCPServerTunnel]\n", "[UDPServerTunnel]\n" }) {
            for (String target : new String[] {
                "0.0.0.0:25566", "10.10.0.2:25566", "192.168.1.5:25566", "169.254.169.254:80", "localhost:25566",
                "$TARGET", "[::]:25566", "[::ffff:127.0.0.1]:25566", "127.0.0.1", "127.0.0.1:0", "127.1:25566", ""
            }) {
                assertRejected(device + section + "ListenPort = 25566\nTarget = " + target + "\n", "Target");
            }
            assertRejected(device + section + "ListenPort = 25566\n", "Target");
            for (String port : new String[] { "0", "65536", "025566", "-1", "$PORT", "" }) {
                assertRejected(device + section + "ListenPort = " + port + "\nTarget = 127.0.0.1:1\n", "ListenPort");
            }
            assertRejected(device + section + "Target = 127.0.0.1:1\n", "ListenPort");
            assertRejected(
                device + section + "ListenPort = 1\nTarget = 127.0.0.1:1\nBindAddress = 127.0.0.1:1\n", "not supported"
            );
        }
        assertRejected(
            device + "[TCPServerTunnel]\nListenPort = 1\nTarget = 127.0.0.1:1\nInactivityTimeout = 5\n", "not supported"
        );
        assertRejected(device + "[TCPClientTunnel]\nListenPort = 1\n", "ListenPort");
        assertRejected(
            device.replace("[Interface]\n", "[Interface]\nListenPort = 51820\n") + SERVER_TUNNELS, "ListenPort"
        );
    }

    @Test
    void serverTunnelsRequireNarrowAllowedIps() throws Exception {
        assertRejected(inboundDevice("") + SERVER_TUNNELS, "AllowedIPs is required");
        for (String broad : new String[] {
            "0.0.0.0/0", "::/0", "0.0.0.0/1, 128.0.0.0/1", "10.10.0.1/32, 10.0.0.0/7", "fd00::/8"
        }) {
            assertRejected(inboundDevice("AllowedIPs = " + broad + "\n") + SERVER_TUNNELS, "too broad");
        }
        // The rules apply to every peer, and only together with server tunnels.
        String secondPeer = "[Peer]\nPublicKey = " + FAKE_PSK + "\nEndpoint = 198.51.100.11:51820\n";
        assertRejected(inboundDevice("AllowedIPs = 10.10.0.1/32\n") + secondPeer + SERVER_TUNNELS, "AllowedIPs is required");
        assertTrue(prepare(inboundDevice("AllowedIPs = 0.0.0.0/0\n"), Map.of()).configured());

        WireProxyConfigManager.ResolutionResult subnet =
            prepare(inboundDevice("AllowedIPs = 10.10.0.0/24, fd00::1/128\n") + SERVER_TUNNELS, Map.of());
        assertTrue(subnet.configured());
        assertEquals(2, subnet.warnings().size());
        assertTrue(subnet.warnings().get(1).contains("10.10.0.0/24"));

        assertRejected(
            inboundDevice("AllowedIPs = 10.10.0.1/32\n").replace("Address = 10.10.0.2/32\n", "") + SERVER_TUNNELS,
            "Address is required"
        );
    }

    @Test
    void rejectsServerTunnelConflictsAndWarnsAboutAdminPorts() throws Exception {
        String device = inboundDevice("AllowedIPs = 10.10.0.1/32\n");
        for (String section : new String[] { "[TCPServerTunnel]\n", "[UDPServerTunnel]\n" }) {
            String tunnel = section + "ListenPort = 25566\nTarget = 127.0.0.1:";
            assertRejected(device + tunnel + "1\n" + tunnel + "2\n", "more than one section");
            String client = section.startsWith("[TCP") ? "[TCPClientTunnel]\n" : "[UDPProxyTunnel]\n";
            String bind = "BindAddress = 127.0.0.1:1\nTarget = 10.10.0.1:1\n";
            assertRejected(device + tunnel + "1\n" + client + bind, "client tunnel");
            assertTrue(prepare(device + tunnel + "2\n" + client + bind, Map.of()).configured());
        }

        List<String> warnings =
            prepare(device + "[TCPServerTunnel]\nListenPort = 1\nTarget = 127.0.0.1:25575\n", Map.of()).warnings();
        assertEquals(2, warnings.size());
        assertTrue(warnings.get(1).contains("25575"));
    }

    @Test
    void tunnelOverridesNeverTouchServerTunnels() throws Exception {
        WireProxyConfigManager.ResolutionResult result = prepare(
            inboundDevice("AllowedIPs = 10.10.0.1/32\n") + SERVER_TUNNELS,
            Map.of(
                WireProxyConfigManager.ENV_BIND_ADDRESS, "127.0.0.1:4000",
                WireProxyConfigManager.ENV_TARGET, "10.10.0.1:4000"
            )
        );
        String snapshot = Files.readString(result.effectiveConfigPath());
        assertTrue(snapshot.contains("[TCPClientTunnel]\nBindAddress = 127.0.0.1:4000\nTarget = 10.10.0.1:4000\n"));
        assertTrue(snapshot.endsWith(SERVER_TUNNELS));
    }

    @Test
    void rejectsFixedInterfaceListenPortAndInvalidMtuOrKeepalive() throws Exception {
        String withListenPort = """
            [Interface]
            PrivateKey = %s
            Address = 10.10.0.2/32
            ListenPort = 51820

            [Peer]
            PublicKey = %s
            Endpoint = 198.51.100.10:51820
            """.formatted(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        WireProxyConfigManager.ResolutionResult lp = prepare(withListenPort, Map.of());
        assertFalse(lp.configured());
        assertTrue(lp.unconfiguredReason().contains("ListenPort"));

        String badMtu = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB).replace("Address = 10.10.0.2/32", "MTU = 100");
        assertFalse(prepare(badMtu, Map.of()).configured());

        String badKeepalive = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB).replace("PersistentKeepalive = 25", "PersistentKeepalive = -5");
        assertFalse(prepare(badKeepalive, Map.of()).configured());
    }

    @Test
    void enforcesNumericLoopbackBindAddressAndNumericTargetOnClientTunnels() throws Exception {
        String base = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);

        // Valid numeric loopback binds
        assertTrue(prepare(base + "[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = 10.10.0.1:25565\n",
            Map.of()).configured());
        assertTrue(prepare(base + "[TCPClientTunnel]\nBindAddress = 127.42.0.9:25566\nTarget = 10.10.0.1:25565\n",
            Map.of()).configured());
        assertTrue(prepare(base + "[UDPProxyTunnel]\nBindAddress = [::1]:24454\nTarget = [fd00::1]:24454\n",
            Map.of()).configured());

        // Forbidden binds: wildcard, empty-host, LAN, hostname, env expansion
        String[] badBinds = {
            "0.0.0.0:25566",
            "[::]:25566",
            ":25566",
            "localhost:25566",
            "10.10.0.2:25566",
            "192.168.1.5:25566",
            "$MY_BIND"
        };
        for (String bind : badBinds) {
            WireProxyConfigManager.ResolutionResult res = prepare(
                base + "[TCPClientTunnel]\nBindAddress = " + bind + "\nTarget = 10.10.0.1:25565\n",
                Map.of("MY_BIND", "127.0.0.1:25566")
            );
            assertFalse(res.configured(), "Must reject non-numeric-loopback BindAddress: " + bind);
        }

        // Forbidden targets: hostname, missing port, env expansion
        for (String target : new String[] { "backend.internal:25565", "10.10.0.1", "$TARGET" }) {
            WireProxyConfigManager.ResolutionResult res = prepare(
                base + "[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = " + target + "\n",
                Map.of("TARGET", "10.10.0.1:25565")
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
    void acceptsUnambiguousSyntaxVariants() throws Exception {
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
        String conf = "WGConfig = wg0.conf\n[TCPClientTunnel]\nBindAddress = 127.0.0.1:25566\nTarget = 10.10.0.1:25565\n";
        assertTrue(prepare(conf, Map.of()).unconfiguredReason().contains("does not exist"));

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
    void neverEchoesMisplacedSecretInWgConfigErrors() throws Exception {
        String conf = "WGConfig = " + FAKE_PRIV_KEY + "\n";
        Path file = tempDir.resolve(FAKE_PRIV_KEY);

        assertRejected(conf, "does not exist");
        assertRejected("WGConfig = /" + FAKE_PRIV_KEY + "\n", "relative path");
        assertRejected("WGConfig = ../" + FAKE_PRIV_KEY + "\n", "escapes");
        assertRejected("WGConfig = $" + FAKE_PRIV_KEY + "\n", "static relative");

        Files.createDirectory(file);
        assertRejected(conf, "not a readable regular file");
        Files.delete(file);

        Files.write(file, new byte[] { (byte) 0xFF });
        assertRejected(conf, "UTF-8");
        Files.delete(file);

        if (HostPlatform.detect().isPosix()) {
            Files.createSymbolicLink(file, tempDir.resolve("target.conf"));
            assertRejected(conf, "symbolic link");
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

    private void assertRejected(String conf, String expectedReason) throws Exception {
        WireProxyConfigManager.ResolutionResult result = prepare(conf, Map.of());
        assertFalse(result.configured(), "Must reject: " + conf);
        assertTrue(result.unconfiguredReason().contains(expectedReason), result.unconfiguredReason());
        assertFalse(result.unconfiguredReason().contains(FAKE_PRIV_KEY), result.unconfiguredReason());
        assertFalse(Files.exists(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME)));
    }

    @Test
    void snapshotIsGeneratedCanonicallyFromValidatedFields() throws Exception {
        String conf = "\uFEFF; caf\u00e9 comment\r\n[iNTERFACE] # home\r\n\tprivatekey: \"" + FAKE_PRIV_KEY + "\" ; inline\r\n"
            + "dns = 10.0.0.1 ,FD00:0:0::0:53\r\nADDRESS='10.10.0.2/24,fd00::2'\r\nmtu=1400\r\n"
            + "[peer]\r\npersistentKEEPALIVE = 5\r\nallowedips = 0.0.0.0/0,::/0\r\nendpoint = VPN.MyExample.com:51820\r\n"
            + "presharedkey = " + FAKE_PSK + "\r\npublickey = $PEER\r\n"
            + "[udpproxytunnel]\r\ninactivitytimeout = 60\r\ntarget = [2001:DB8:0:0:1:0:0:1]:1\r\nbindaddress = [0:0:0:0:0:0:0:1]:2\r\n";
        WireProxyConfigManager.ResolutionResult result = prepare(conf, Map.of("PEER", FAKE_PEER_PUB));
        assertTrue(result.configured(), result.unconfiguredReason());
        assertEquals("""
            [Interface]
            PrivateKey = %s
            Address = 10.10.0.2/24, fd00::2
            DNS = 10.0.0.1, fd00::53
            MTU = 1400

            [Peer]
            PublicKey = %s
            PresharedKey = %s
            Endpoint = vpn.myexample.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 5

            [UDPProxyTunnel]
            BindAddress = [::1]:2
            Target = [2001:db8::1:0:0:1]:1
            InactivityTimeout = 60
            """.formatted(FAKE_PRIV_KEY, FAKE_PEER_PUB, FAKE_PSK), Files.readString(result.effectiveConfigPath()));
    }

    @Test
    void rejectsSyntaxThatGoIniCouldReadDifferently() throws Exception {
        String device = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        String inInterface = device.replace("Address = 10.10.0.2/32", "%s");
        for (String line : new String[] {
            "\"ListenPort\" = 51820",
            "`ListenPort` = 51820",
            "\"\"\"ListenPort\"\"\" = 51820",
            "ListenPort\u00a0= 51820",
            "\u2003ListenPort = 51820",
            "Listen Port = 51820",
            "- = 51820",
            "= 51820"
        }) {
            assertRejected(inInterface.formatted(line), "invalid directive name");
        }
        assertRejected(inInterface.formatted("Address = 10.0.0.1\u00a0"), "non-ASCII");
        assertRejected(inInterface.formatted("Address = 10.0.0.1#x"), "ambiguous '#'");
        assertRejected(inInterface.formatted("Address = `10.0.0.1"), "ambiguous quoting");
        assertRejected(inInterface.formatted("Address = \"\"\"10.0.0.1"), "ambiguous quoting");
        assertRejected(inInterface.formatted("Address = 10.0.0.1 \\"), "line continuation");
        assertRejected(inInterface.formatted("Address = 10.0.0.1\rListenPort = 1"), "control characters");
        assertRejected(inInterface.formatted("Address = 10.0.0.1\u0085ListenPort = 1"), "control characters");
        assertRejected(device + "[ TCPClientTunnel ]\n", "malformed section header");
        assertRejected(device + "[TCPClientTunnel\n", "malformed section header");
        // A misplaced key must not be echoed, whether it is read as a name or as a whole line.
        assertRejected(inInterface.formatted(FAKE_PRIV_KEY), "line 3");
        assertRejected(inInterface.formatted(FAKE_PRIV_KEY.substring(0, 43)), "line 3");
    }

    @Test
    void rejectsDuplicateUnknownListenPortAndShellHookDirectives() throws Exception {
        String device = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        String inInterface = device.replace("Address = 10.10.0.2/32", "%s");
        assertRejected(inInterface.formatted("privatekey = " + FAKE_PSK), "repeats a directive");
        assertRejected(device + "AllowedIPs = 10.0.0.0/8\n", "repeats a directive");
        assertRejected(inInterface.formatted("ListenPort ="), "ListenPort");
        for (String hook : new String[] { "PreUp", "PostUp", "PreDown", "postdown" }) {
            assertRejected(inInterface.formatted(hook + " = touch /tmp/x"), "shell hook");
        }
        for (String name : new String[] { "Table", "SaveConfig", "CheckAlive", "Endpoint", "Bogus" }) {
            assertRejected(inInterface.formatted(name + " = 1"), "not supported");
        }
        String tunnel = "[%s]\nBindAddress = 127.0.0.1:1\nTarget = 10.0.0.1:1\n%s = 5\n";
        assertRejected(device + tunnel.formatted("TCPClientTunnel", "InactivityTimeout"), "not supported");
        // wireproxy v1.1.3 only knows InactivityTimeout and would silently ignore Timeout.
        assertRejected(device + tunnel.formatted("UDPProxyTunnel", "Timeout"), "not supported");
        assertTrue(prepare(device + tunnel.formatted("UDPProxyTunnel", "InactivityTimeout"), Map.of()).configured());
        assertRejected("Bogus = 1\n" + device, "only WGConfig");
        assertRejected(device + "[Interface]\nPrivateKey = " + FAKE_PSK + "\n", "exactly one [Interface]");
        assertRejected("[Interface]\nPrivateKey = " + FAKE_PRIV_KEY + "\n", "[Peer]");
    }

    @Test
    void rejectsNestedWgConfigAndMixedDeviceSources() throws Exception {
        String device = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        Path wg = tempDir.resolve("wg0.conf");
        String outer = "WGConfig = wg0.conf\n";

        Files.writeString(wg, device);
        assertTrue(prepare(outer, Map.of()).configured());
        assertRejected(outer + "[Interface]\nPrivateKey = " + FAKE_PSK + "\n", "cannot be combined");
        assertRejected(outer + "[Peer]\nPublicKey = " + FAKE_PSK + "\n", "cannot be combined");
        assertRejected(outer + outer, "repeats a directive");
        assertRejected("[TCPClientTunnel]\n" + outer, "inside a section");

        Files.writeString(wg, "WGConfig = other.conf\n" + device);
        assertRejected(outer, "nested WGConfig");
        Files.writeString(wg, device + "WGConfig = other.conf\n");
        assertRejected(outer, "inside a section");
        Files.writeString(wg, "MTU = 1400\n" + device);
        assertRejected(outer, "outside any section");
        Files.writeString(wg, device + "[TCPClientTunnel]\nBindAddress = 127.0.0.1:1\nTarget = 10.0.0.1:1\n");
        assertRejected(outer, "only contain [Interface] and [Peer]");
        Files.writeString(wg, device + device);
        assertRejected(outer, "exactly one [Interface]");
    }

    @Test
    void rejectsNonCanonicalAddressesAndMalformedEndpointHosts() throws Exception {
        String device = validDevice(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        for (String endpoint : new String[] {
            "010.0.0.1:1", "1.2.3:1", "1.2.3.256:1", "0x7f000001:1", "a.0x1:1", "a..b:1", ".a:1", "a.:1", "-a.b:1",
            "a-.b:1", "a_b.c:1", "a b:1", "a/b:1", "$HOST:1", "a".repeat(64) + ".b:1", "a:0", "a:65536", "a:01", "a:+1",
            "a:", "::1:1", "[::1]", "[::1%lo]:1", "[1::2::3]:1", "[1:2]:1", "[a.b]:1", "[::ffff:1.2.3.4]:1", "[::1.2.3.04]:1"
        }) {
            assertRejected(device.replace("198.51.100.10:51820", endpoint), "Endpoint");
        }
        for (String endpoint : new String[] {
            "a:1", "vpn-1.test.net:65535", "1a.b2:1", "1.2.3.4:1", "[2001:db8::1]:1", "[64:ff9b::1.2.3.4]:1"
        }) {
            assertTrue(prepare(device.replace("198.51.100.10:51820", endpoint), Map.of()).configured(), endpoint);
        }
        for (String bind : new String[] { "127.000.0.1:1", "0127.0.0.1:1", "127.1:1", "[::ffff:127.0.0.1]:1", "[::2]:1" }) {
            assertRejected(device + "[TCPClientTunnel]\nBindAddress = " + bind + "\nTarget = 10.0.0.1:1\n", "loopback");
        }
        assertRejected(device + "[TCPClientTunnel]\nBindAddress = 127.0.0.1:1\nTarget = 010.0.0.1:1\n", "Target");
        assertRejected(device.replace("10.10.0.2/32", "010.10.0.2/32"), "Address");
        assertRejected(device.replace("10.10.0.2/32", "10.10.0.2/33"), "Address");
        assertRejected(device.replace("10.10.0.1/32", "10.10.0.1/32,,"), "AllowedIPs");
        assertRejected(device.replace("PersistentKeepalive = 25", "PersistentKeepalive = 025"), "PersistentKeepalive");
    }

    @Test
    void opensConfigFilesWithoutFollowingSymlinks() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        Path real = Files.writeString(tempDir.resolve("real.conf"), "text");
        Path link = Files.createSymbolicLink(tempDir.resolve("link.conf"), real);
        assertEquals("text", WireProxyConfigManager.readConfig(real));
        // Covers a link swapped in after the path checks, which only the open itself can detect.
        assertThrows(IOException.class, () -> WireProxyConfigManager.readConfig(link));
    }
}
