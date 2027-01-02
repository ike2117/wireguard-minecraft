package com.github.ike2117.wireguard.config;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.binary.HostPlatform;
import com.github.ike2117.wireguard.config.WireProxyConfigManager.ResolutionResult;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DeviceKeyTest {
    /** RFC 7748, section 6.1. */
    private static final String ALICE_PRIVATE =
        base64("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    private static final String ALICE_PUBLIC =
        base64("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    private static final String BOB_PRIVATE =
        base64("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    private static final String BOB_PUBLIC =
        base64("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

    private static final String PEER = """

        [Peer]
        PublicKey = %s
        Endpoint = 198.51.100.10:51820
        AllowedIPs = 10.10.0.1/32
        """.formatted(BOB_PUBLIC);
    private static final String NO_KEY = "[Interface]\nAddress = 10.10.0.2/32\n" + PEER;

    @TempDir
    Path tempDir;

    private Path conf;
    private Path keyFile;
    private Path publicFile;

    @BeforeEach
    void paths() {
        conf = tempDir.resolve("wireproxy.conf");
        keyFile = tempDir.resolve("wireguard.key");
        publicFile = tempDir.resolve("wireguard.pub");
    }

    private static String base64(String hex) {
        return Base64.getEncoder().encodeToString(HexFormat.of().parseHex(hex));
    }

    private static String withKey(String value) {
        return NO_KEY.replace("[Interface]\n", "[Interface]\nPrivateKey = " + value + "\n");
    }

    private static String comment(String key) {
        return "# Your public key (give this to the proxy): " + key;
    }

    private ResolutionResult prepare(String content, Map<String, String> env) throws IOException {
        Files.writeString(conf, content);
        return new WireProxyConfigManager(env).prepareConfig(tempDir);
    }

    private ResolutionResult prepare(String content) throws IOException {
        return prepare(content, Map.of());
    }

    private String snapshot() throws IOException {
        return Files.readString(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME));
    }

    private void assertHalted(ResolutionResult result, String reason) {
        assertFalse(result.configured());
        assertTrue(result.unconfiguredReason().contains(reason), result.unconfiguredReason());
        assertNull(result.publicKey());
        assertFalse(Files.exists(tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME)));
    }

    @Test
    void derivesPublicKeysOfRfc7748() throws Exception {
        assertEquals(ALICE_PUBLIC, DeviceKeyStore.derive(ALICE_PRIVATE));
        assertEquals(BOB_PUBLIC, DeviceKeyStore.derive(BOB_PRIVATE));
    }

    @Test
    void generatesOnceAndKeepsTheKey() throws Exception {
        ResolutionResult first = new WireProxyConfigManager(Map.of()).prepareConfig(tempDir);
        assertFalse(first.configured());
        assertTrue(first.createdKey());
        String key = Files.readString(keyFile).strip();
        assertEquals(DeviceKeyStore.derive(key), first.publicKey());
        assertEquals(first.publicKey(), Files.readString(publicFile).strip());
        byte[] raw = Base64.getDecoder().decode(key);
        assertEquals(32, raw.length);
        assertEquals(0, raw[0] & 7);
        assertEquals(64, raw[31] & 192);
        assertFalse(Files.readString(conf).contains(key));

        // The operator fills in the peer, or even starts over with a new file.
        ResolutionResult second = prepare(NO_KEY);
        assertTrue(second.configured(), second.unconfiguredReason());
        assertFalse(second.createdKey());
        assertEquals(first.publicKey(), second.publicKey());
        assertTrue(snapshot().contains("PrivateKey = " + key + "\n"));
        assertTrue(second.redactSecrets().contains(key));
        assertFalse(second.toString().contains(key), "toString must not contain the private key");
        Files.delete(conf);
        assertEquals(first.publicKey(), new WireProxyConfigManager(Map.of()).prepareConfig(tempDir).publicKey());
        assertEquals(key, Files.readString(keyFile).strip());

        if (HostPlatform.detect().isPosix()) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keyFile)));
        }
        try (var files = Files.list(tempDir)) {
            assertFalse(files.anyMatch(file -> file.toString().endsWith(".tmp")));
        }

        Path other = Files.createDirectory(tempDir.resolve("other"));
        assertNotEquals(first.publicKey(), new WireProxyConfigManager(Map.of()).prepareConfig(other).publicKey());
    }

    @Test
    void generatesForEmptyKeyAndOldPlaceholderOnly() throws Exception {
        for (String none : new String[] { "", "REPLACE_WITH_YOUR_PRIVATE_KEY" }) {
            assertTrue(prepare(withKey(none), Map.of("WG_PRIVATE_KEY", " ")).configured());
            assertTrue(Files.exists(keyFile));
            Files.delete(keyFile);
            Files.delete(publicFile);
        }
        for (String value : new String[] { "$UNSET", "$BLANK", "<BACKEND_PRIVATE_KEY>", "CHANGEME", "not-a-key",
            ALICE_PRIVATE.substring(1) }) {
            assertHalted(prepare(withKey(value), Map.of("BLANK", "")), "[Interface] PrivateKey");
        }
        for (String override : new String[] { "broken", "REPLACE_WITH_YOUR_PRIVATE_KEY" }) {
            assertHalted(prepare(NO_KEY, Map.of("WG_PRIVATE_KEY", override)), "[Interface] PrivateKey");
            assertHalted(prepare(withKey(ALICE_PRIVATE), Map.of("WG_PRIVATE_KEY", override)), "[Interface] PrivateKey");
        }
        assertHalted(prepare("[Interface\n"), "line 1");
        assertHalted(prepare(PEER), "[Interface] section");
        assertHalted(prepare("[Interface]\n" + NO_KEY), "exactly one [Interface]");
        assertHalted(prepare("WGConfig = missing.conf\n"), "WGConfig file does not exist");
        assertFalse(Files.exists(keyFile));
        assertFalse(Files.exists(publicFile));
    }

    @Test
    void usesKeysOfTheOperatorFromEverySource() throws Exception {
        Files.writeString(tempDir.resolve("wg0.conf"), withKey(ALICE_PRIVATE));
        for (ResolutionResult result : new ResolutionResult[] {
            prepare(withKey(ALICE_PRIVATE)),
            prepare(withKey("$KEY"), Map.of("KEY", ALICE_PRIVATE)),
            prepare(NO_KEY, Map.of("WG_PRIVATE_KEY", ALICE_PRIVATE)),
            prepare("WGConfig = wg0.conf\n")
        }) {
            assertTrue(result.configured(), result.unconfiguredReason());
            assertEquals(ALICE_PUBLIC, result.publicKey());
            assertFalse(result.createdKey());
            assertFalse(Files.exists(keyFile));
            assertTrue(snapshot().contains("PrivateKey = " + ALICE_PRIVATE + "\n"));
        }
        // Losing the configured key must not give this host a new identity.
        assertHalted(prepare(NO_KEY), "the private key of this server is gone");
        assertFalse(Files.exists(keyFile));
        // Changing it on purpose is fine, and a stored key does not override it.
        Files.writeString(keyFile, ALICE_PRIVATE);
        assertEquals(BOB_PUBLIC, prepare(withKey(BOB_PRIVATE)).publicKey());
        assertEquals(ALICE_PRIVATE, Files.readString(keyFile));
    }

    @Test
    void lostOrDamagedKeyHaltsInsteadOfRotating() throws Exception {
        String publicKey = prepare(NO_KEY).publicKey();
        String key = Files.readString(keyFile);
        assertTrue(Files.readString(conf).contains(comment(publicKey)));

        Files.delete(keyFile);
        assertHalted(new WireProxyConfigManager(Map.of()).prepareConfig(tempDir), "the private key of this server is gone");
        assertFalse(Files.exists(keyFile));
        assertTrue(Files.readString(conf).contains(comment("(unknown)")));
        assertFalse(Files.readString(conf).contains(publicKey));

        for (String damaged : new String[] { "", "\0\0\0", key.substring(4), "\uFFFD" }) {
            Files.writeString(keyFile, damaged);
            ResolutionResult result = prepare(NO_KEY);
            assertHalted(result, "wireguard.key is damaged");
            assertTrue(key.length() > 8 && !result.unconfiguredReason().contains(key.substring(4, 20)));
            assertEquals(damaged, Files.readString(keyFile));
        }
        Files.writeString(keyFile, ALICE_PRIVATE);
        assertHalted(prepare(NO_KEY), "does not belong to the last used public key");
        assertEquals(publicKey, Files.readString(publicFile).strip());

        Files.writeString(keyFile, key);
        assertEquals(publicKey, prepare(NO_KEY).publicKey());
        // Deleting only the record is deliberate: the public key is derived again.
        Files.delete(publicFile);
        assertEquals(publicKey, prepare(NO_KEY).publicKey());
        assertEquals(publicKey, Files.readString(publicFile).strip());
    }

    @Test
    void rejectedConfigDoesNotChangeTheRecordedKey() throws Exception {
        prepare(withKey(ALICE_PRIVATE));
        String otherKey = withKey(BOB_PRIVATE);
        for (String rejected : new String[] {
            otherKey.replace("198.51.100.10:51820", "wg.example.com:51820"),
            otherKey + "[TCPServerTunnel]\nListenPort = 1\nTarget = 192.0.2.1:1\n"
        }) {
            assertFalse(prepare(rejected).configured());
            assertEquals(ALICE_PUBLIC, Files.readString(publicFile).strip());
        }
        assertTrue(prepare(otherKey).configured());
        assertEquals(BOB_PUBLIC, Files.readString(publicFile).strip());
    }

    @Test
    void neverOverwritesOtherContentInManagedFiles() throws Exception {
        String device = withKey(ALICE_PRIVATE);
        for (Path managed : new Path[] { publicFile, keyFile }) {
            Files.writeString(managed, device);
            assertHalted(prepare("WGConfig = " + managed.getFileName() + "\n"), "managed by the mod");
            if (HostPlatform.detect().isPosix()) {
                Path alias = tempDir.resolve("alias.conf");
                Files.createLink(alias, managed);
                assertHalted(prepare("WGConfig = ./alias.conf\n"), "managed by the mod");
                Files.delete(alias);
            }
            assertEquals(device, Files.readString(managed));
            Files.delete(managed);
        }
        // Without a reference to it, unrelated content is kept as well, and the tunnel still works.
        Files.writeString(publicFile, device);
        for (String conf : new String[] { device, device.replace(ALICE_PRIVATE, "$KEY") }) {
            ResolutionResult result = prepare(conf, Map.of("KEY", BOB_PRIVATE));
            assertTrue(result.configured(), result.unconfiguredReason());
            assertTrue(result.warnings().stream().anyMatch(w -> w.contains("was left alone")), result.warnings().toString());
            assertEquals(device, Files.readString(publicFile));
        }
        assertHalted(prepare(NO_KEY), "does not contain a valid public key");
        assertEquals(device, Files.readString(publicFile));
        assertFalse(Files.exists(keyFile));
    }

    @Test
    void unreadableRecordDoesNotBringBackAnOlderStoredKey() throws Exception {
        String generated = prepare(NO_KEY).publicKey();
        for (String invalid : new String[] { "my notes", "", " \n" }) {
            // The record may be damaged before or after another key was in use.
            Files.writeString(publicFile, invalid);
            assertEquals(BOB_PUBLIC, prepare(withKey(BOB_PRIVATE)).publicKey());
            Files.writeString(publicFile, invalid);

            ResolutionResult result = prepare(NO_KEY);
            assertHalted(result, "does not contain a valid public key");
            assertTrue(result.unconfiguredReason().contains("Move that file away"));
            assertEquals(invalid, Files.readString(publicFile));
        }
        // The documented way out.
        Files.delete(publicFile);
        assertEquals(generated, prepare(NO_KEY).publicKey());
    }

    @Test
    void keepsAReferencedFileAtTheSnapshotPath() throws Exception {
        Path runtime = tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME);
        String device = withKey(ALICE_PRIVATE);
        String reference = "WGConfig = ./" + WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME + "\n";
        Files.writeString(runtime, device);
        for (String conf : new String[] { reference, reference + "[Interface\n" }) {
            assertFalse(prepare(conf).configured());
            assertEquals(device, Files.readString(runtime));
        }
        assertThrows(IOException.class, () -> prepare(reference, Map.of("WG_MTU", "1\n2")));
        WireProxyConfigManager.cleanupRuntimeConfig(tempDir); // as after a failed start, or when stopping
        assertEquals(device, Files.readString(runtime));

        assertFalse(prepare("[Interface\n").configured());
        assertFalse(Files.exists(runtime), "an unreferenced snapshot is still removed");
    }

    @Test
    void serversSharingADirectoryAgreeOnOneKey() throws Exception {
        int servers = 6;
        ExecutorService pool = Executors.newFixedThreadPool(servers);
        try {
            for (int round = 0; round < 40; round++) {
                Path dir = Files.createTempDirectory(tempDir, "shared");
                CyclicBarrier barrier = new CyclicBarrier(servers);
                List<Future<ResolutionResult>> results = new ArrayList<>();
                for (int i = 0; i < servers; i++) {
                    results.add(pool.submit(() -> {
                        barrier.await();
                        return new WireProxyConfigManager(Map.of()).prepareConfig(dir);
                    }));
                }
                for (Future<ResolutionResult> result : results) {
                    result.get();
                }
                String stored = DeviceKeyStore.derive(Files.readString(dir.resolve("wireguard.key")).strip());
                int created = 0;
                int createdDefaults = 0;
                for (Future<ResolutionResult> result : results) {
                    assertEquals(stored, result.get().publicKey(), result.get().toString());
                    created += result.get().createdKey() ? 1 : 0;
                    createdDefaults += result.get().createdDefaultFile() ? 1 : 0;
                }
                assertEquals(1, created);
                assertEquals(1, createdDefaults);
                assertEquals(stored, Files.readString(dir.resolve("wireguard.pub")).strip());
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void importsKeyFileAndRestrictsItsPermissions() throws Exception {
        Files.writeString(keyFile, "\uFEFF" + ALICE_PRIVATE + "\r\n");
        boolean posix = HostPlatform.detect().isPosix();
        if (posix) {
            Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-r--r--"));
        }
        ResolutionResult result = prepare(NO_KEY);
        assertEquals(ALICE_PUBLIC, result.publicKey());
        assertFalse(result.createdKey());
        if (posix) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keyFile)));
        }
    }

    @Test
    void refusesSymlinksAndUnreadableKeyFiles() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX symlinks");
        Path target = tempDir.resolve("target");
        for (Path link : new Path[] { keyFile, publicFile }) {
            Files.createSymbolicLink(link, target); // dangling: must not count as absent
            assertThrows(IOException.class, () -> prepare(NO_KEY));
            assertFalse(Files.exists(target));
            Files.delete(link);
        }
        Files.createDirectory(keyFile);
        assertThrows(IOException.class, () -> prepare(NO_KEY));
        assertFalse(Files.exists(publicFile));
    }

    /** Opening a named pipe for reading blocks until something writes to it. */
    @Test
    void refusesNamedPipesWithoutBlocking() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires mkfifo");
        Path runtime = tempDir.resolve(WireProxyConfigManager.RUNTIME_CONFIG_FILE_NAME);
        for (String config : new String[] { NO_KEY, withKey(ALICE_PRIVATE) }) {
            for (Path pipe : new Path[] { conf, publicFile, keyFile }) {
                if (pipe.equals(keyFile) && !config.equals(NO_KEY)) {
                    continue; // not read if there is a key in the config
                }
                Files.deleteIfExists(conf);
                if (!pipe.equals(conf)) {
                    Files.writeString(conf, config);
                }
                Files.writeString(runtime, "x");
                assertEquals(0, new ProcessBuilder("mkfifo", pipe.toString()).start().waitFor());
                assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
                    IOException e = assertThrows(
                        IOException.class, () -> new WireProxyConfigManager(Map.of()).prepareConfig(tempDir));
                    assertTrue(e.getMessage().contains("must be a regular file"), e.getMessage());
                    WireProxyConfigManager.cleanupRuntimeConfig(tempDir); // as after every failed start
                });
                // Whether the config refers to the snapshot is unknown if it cannot be read.
                assertEquals(pipe.equals(conf), Files.exists(runtime));
                Files.delete(pipe);
            }
        }
    }

    @Test
    void commentIsTheOnlyChangeAndStaysAccurate() throws Exception {
        String original = "\uFEFF# mine ü\r\n\r\n  [INTERFACE]  ; note\r\nAddress=10.10.0.2/32\r\n\r\n#x\r\n"
            + PEER.strip().replace("\n", "\r\n");
        boolean posix = HostPlatform.detect().isPosix();
        Files.writeString(conf, original);
        if (posix) {
            Files.setPosixFilePermissions(conf, PosixFilePermissions.fromString("rw-r-----"));
        }
        WireProxyConfigManager manager = new WireProxyConfigManager(Map.of());
        ResolutionResult result = manager.prepareConfig(tempDir);
        assertTrue(result.configured(), result.unconfiguredReason());
        assertEquals(
            original.replace("; note\r\n", "; note\r\n" + comment(result.publicKey()) + "\r\n"),
            Files.readString(conf)
        );
        if (posix) {
            assertEquals("rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(conf)));
        }
        // No write without a change.
        Object before = Files.getLastModifiedTime(conf);
        byte[] bytes = Files.readAllBytes(conf);
        Thread.sleep(20);
        manager.prepareConfig(tempDir);
        assertEquals(before, Files.getLastModifiedTime(conf));
        assertArrayEquals(bytes, Files.readAllBytes(conf));
        assertFalse(snapshot().contains("Your public key"));

        // Switching to an own key updates the comment, including text and position chosen by the operator.
        String edited = withKey(ALICE_PRIVATE) + "  " + comment(result.publicKey()) + " (VPS 2)\n";
        assertTrue(prepare(edited).configured());
        assertEquals(edited.replace(result.publicKey(), ALICE_PUBLIC), Files.readString(conf));
        prepare(edited.replace(ALICE_PRIVATE, "$UNSET"));
        assertTrue(Files.readString(conf).endsWith(comment("(unknown)") + " (VPS 2)\n"));

        // Files with an own key and no comment, and files that do not parse, are left alone.
        for (String untouched : new String[] { withKey(ALICE_PRIVATE), comment(BOB_PUBLIC) + "\n[Interface\n" }) {
            prepare(untouched);
            assertEquals(untouched, Files.readString(conf));
        }
    }

    @Test
    void writeProtectedConfigStillWorksWithoutComment() throws Exception {
        Assumptions.assumeTrue(HostPlatform.detect().isPosix(), "Requires POSIX permissions");
        Files.writeString(conf, NO_KEY);
        Files.setPosixFilePermissions(conf, PosixFilePermissions.fromString("r--r--r--"));
        Assumptions.assumeFalse(Files.isWritable(conf), "Running as root");
        ResolutionResult result = new WireProxyConfigManager(Map.of()).prepareConfig(tempDir);
        assertTrue(result.configured(), result.unconfiguredReason());
        assertEquals(NO_KEY, Files.readString(conf));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("public key comment")), result.warnings().toString());
    }

    @Test
    void commentGoesToTheTopWithoutInterfaceSection() {
        for (String mark : new String[] { "", "\uFEFF" }) {
            String first = PublicKeyComment.update(mark + "WGConfig = a\n", "K", true);
            assertEquals(mark + comment("K") + "\nWGConfig = a\n", first);
            assertEquals(first, PublicKeyComment.update(first, "K", true));
            assertEquals(mark + comment("L") + "\nWGConfig = a\n", PublicKeyComment.update(first, "L", true));
        }
        assertEquals("[Interface]\n" + comment("K"), PublicKeyComment.update("[Interface]", "K", true));
        assertEquals("# [Interface]\n[Interface]\n" + comment("K") + "\n",
            PublicKeyComment.update("# [Interface]\n[Interface]\n", "K", true));
        assertEquals(comment("K") + "\r\n", PublicKeyComment.update(comment("").strip() + "\r\n", "K", false));
    }
}
