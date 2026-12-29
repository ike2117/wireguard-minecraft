package com.github.ike2117.wireguard.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WireProxyConfigManagerTest {
    private static final String FAKE_PRIV_KEY = "cGxhaW50ZXh0X2Zha2VfcHJpdmF0ZV9rZXlfMzJiISE=";
    private static final String FAKE_PEER_PUB = "cGxhaW50ZXh0X2Zha2VfcHVibGljX2tleV8zMmJhISE=";
    private static final String FAKE_PSK = "cGxhaW50ZXh0X2Zha2VfcHNrX2tleV8zMmJ5dGVzISE=";

    @TempDir
    Path tempDir;

    @Test
    void firstRunGeneratesDefaultTemplateAndHaltsOnPlaceholders() throws Exception {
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
        assertTrue(content.contains("[TCPServerTunnel]"));
        assertTrue(content.contains("[UDPServerTunnel]"));
        assertTrue(content.contains("25565"));
        assertTrue(content.contains("24454"));
    }

    @Test
    void preservesRawWireProxyConfigPassthroughWhenNoEnvOverrides() throws Exception {
        String customConfig = """
            # Custom multi-tunnel wireproxy config
            [Interface]
            PrivateKey = %s
            Address = 10.77.0.2/32
            DNS = 1.1.1.1

            [Peer]
            PublicKey = %s
            Endpoint = 198.51.100.10:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25

            [Socks5]
            BindAddress = 127.0.0.1:1080

            [TCPServerTunnel]
            BindAddress = 10.77.0.2:25565
            Target = 127.0.0.1:25565

            [UDPServerTunnel]
            BindAddress = 10.77.0.2:24454
            Target = 127.0.0.1:24454
            """.formatted(FAKE_PRIV_KEY, FAKE_PEER_PUB);

        Path confFile = tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME);
        Files.writeString(confFile, customConfig, StandardCharsets.UTF_8);

        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertTrue(result.configured());
        assertFalse(result.temporaryRuntimeFile());
        assertEquals(confFile, result.effectiveConfigPath());
        assertEquals(customConfig, Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8));
    }

    @Test
    void appliesEnvironmentOverridesAndWritesRestrictiveRuntimeConfig() throws Exception {
        // Start with default placeholder file + custom [Socks5] section to verify passthrough preservation
        String initial = WireProxyConfigManager.defaultTemplate() + "\n[Socks5]\nBindAddress = 127.0.0.1:1080\n";
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), initial, StandardCharsets.UTF_8);

        Map<String, String> env = Map.of(
            WireProxyConfigManager.ENV_PRIVATE_KEY, FAKE_PRIV_KEY,
            WireProxyConfigManager.ENV_PEER_PUBLIC_KEY, FAKE_PEER_PUB,
            WireProxyConfigManager.ENV_PRESHARED_KEY, FAKE_PSK,
            WireProxyConfigManager.ENV_ENDPOINT, "203.0.113.5:51820",
            WireProxyConfigManager.ENV_ADDRESS, "10.99.0.5/32",
            WireProxyConfigManager.ENV_MTU, "1380",
            WireProxyConfigManager.ENV_KEEPALIVE, "20",
            WireProxyConfigManager.ENV_BIND_ADDRESS, "10.99.0.5:25565",
            WireProxyConfigManager.ENV_TARGET, "127.0.0.1:25565"
        );

        WireProxyConfigManager manager = new WireProxyConfigManager(env);
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertTrue(result.configured());
        assertTrue(result.temporaryRuntimeFile());
        assertEquals(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME), result.effectiveConfigPath());

        String resolved = Files.readString(result.effectiveConfigPath(), StandardCharsets.UTF_8);
        assertTrue(resolved.contains("PrivateKey = " + FAKE_PRIV_KEY));
        assertTrue(resolved.contains("PublicKey = " + FAKE_PEER_PUB));
        assertTrue(resolved.contains("PresharedKey = " + FAKE_PSK));
        assertTrue(resolved.contains("Endpoint = 203.0.113.5:51820"));
        assertTrue(resolved.contains("Address = 10.99.0.5/32"));
        assertTrue(resolved.contains("MTU = 1380"));
        assertTrue(resolved.contains("PersistentKeepalive = 20"));
        assertTrue(resolved.contains("BindAddress = 10.99.0.5:25565"));
        assertTrue(resolved.contains("Target = 127.0.0.1:25565"));
        // Custom section untouched
        assertTrue(resolved.contains("[Socks5]"));
        assertTrue(resolved.contains("BindAddress = 127.0.0.1:1080"));

        // Verify restrictive 0600 POSIX permissions on runtime config
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(result.effectiveConfigPath());
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }

        WireProxyConfigManager.cleanupRuntimeConfig(tempDir);
        assertFalse(Files.exists(result.effectiveConfigPath()));
    }

    @Test
    void detectsExampleEndpointPlaceholderWithoutLeakingSecrets() throws Exception {
        String conf = """
            [Interface]
            PrivateKey = %s
            Address = 10.0.0.2/32

            [Peer]
            PublicKey = %s
            Endpoint = wg.example.com:51820
            """.formatted(FAKE_PRIV_KEY, FAKE_PEER_PUB);
        Files.writeString(tempDir.resolve(WireProxyConfigManager.CONFIG_FILE_NAME), conf, StandardCharsets.UTF_8);

        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        WireProxyConfigManager.ResolutionResult result = manager.prepareConfig(tempDir);

        assertFalse(result.configured());
        assertTrue(result.unconfiguredReason().contains("Endpoint"));
        assertFalse(result.unconfiguredReason().contains(FAKE_PRIV_KEY));
    }
}
