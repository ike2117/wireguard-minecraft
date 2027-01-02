package com.github.ike2117.wireguard.config;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Base64;
import java.util.List;
import javax.crypto.KeyAgreement;

/**
 * Keeps the WireGuard key of a host whose configuration has none, in the formats of {@code wg genkey} and
 * {@code wg pubkey}.
 *
 * <p>{@code wireguard.pub} is not only there to be copied. It records the key that the remote side was told to
 * trust, so a lost or changed private key stops the tunnel instead of silently giving this host a new identity.
 */
final class DeviceKeyStore {
    static final String PRIVATE_KEY_FILE_NAME = "wireguard.key";
    static final String PUBLIC_KEY_FILE_NAME = "wireguard.pub";

    private static final int KEY_BYTES = 32;

    /** {@code publicKey} is {@code null} if this Java runtime cannot derive it. */
    record DeviceKey(String privateKey, String publicKey, boolean created) {
        /** Omits the private key, unlike the default record representation. */
        @Override
        public String toString() {
            return "DeviceKey[publicKey=" + publicKey + ", created=" + created + "]";
        }
    }

    private DeviceKeyStore() {}

    /** Returns the stored key. Creates one only if there is no trace of an earlier key. */
    static DeviceKey loadOrCreate(Path configDir) throws IOException, ConfigIssueException {
        Path keyFile = configDir.resolve(PRIVATE_KEY_FILE_NAME);
        Path publicFile = configDir.resolve(PUBLIC_KEY_FILE_NAME);
        // In this order: another process that creates both at the same time writes the private key first.
        String recorded = readIfPresent(publicFile);
        String stored = readIfPresent(keyFile);
        if (isForeign(recorded)) {
            // The stored key may be older than the last used one, which would then be replaced silently.
            throw new ConfigIssueException(
                PUBLIC_KEY_FILE_NAME + " contains something other than a public key, so it is unknown which key this "
                    + "server used last. Move that file away to use the key in " + PRIVATE_KEY_FILE_NAME
                    + " (or a new one if there is none), and make sure that the remote proxy has the public key shown "
                    + "then. Or set [Interface] PrivateKey to the key to use"
            );
        }
        boolean created = false;
        if (stored == null) {
            if (recorded != null) {
                throw new ConfigIssueException(
                    "the private key of this server is gone: there is no PrivateKey and no " + PRIVATE_KEY_FILE_NAME
                        + ", but " + PUBLIC_KEY_FILE_NAME + " shows that it had one. Restore the key from a backup, or "
                        + "delete " + PUBLIC_KEY_FILE_NAME + " to get a new key, which the remote proxy must then be given"
                );
            }
            String generated = generate();
            // Fails before anything is stored if this Java runtime has no X25519.
            derive(generated);
            try {
                PrivateFiles.create(keyFile, generated + "\n");
                created = true;
            } catch (FileAlreadyExistsException e) {
                // Another process was faster; both use its key.
            }
            stored = readIfPresent(keyFile);
        }
        if (!ClientConfig.isKey(stored)) {
            throw new ConfigIssueException(
                PRIVATE_KEY_FILE_NAME + " is damaged (expected 32 bytes encoded as base64). Restore it from a backup, or "
                    + "delete it and " + PUBLIC_KEY_FILE_NAME + " to get a new key, which the remote proxy must then be given"
            );
        }
        restrictPermissions(keyFile);
        String publicKey = derive(stored);
        if (ClientConfig.isKey(recorded) && !recorded.equals(publicKey)) {
            throw new ConfigIssueException(
                PRIVATE_KEY_FILE_NAME + " does not belong to the last used public key in " + PUBLIC_KEY_FILE_NAME
                    + ". Restore the earlier private key, or delete " + PUBLIC_KEY_FILE_NAME
                    + " if the change is intended, and give the new public key to the remote proxy"
            );
        }
        if (!publicKey.equals(recorded)) {
            PrivateFiles.write(publicFile, publicKey + "\n");
        }
        return new DeviceKey(stored, publicKey, created);
    }

    /** A key of the operator. It must keep working on a Java runtime without X25519. */
    static DeviceKey configured(String privateKey) {
        try {
            return new DeviceKey(privateKey, derive(privateKey), false);
        } catch (ConfigIssueException e) {
            return new DeviceKey(privateKey, null, false);
        }
    }

    /**
     * Records {@code publicKey} as the last used one, so that losing its private key is noticed. Content that is
     * not a key was not written by this class and is left alone.
     */
    static void record(Path configDir, String publicKey, List<String> warnings) throws IOException {
        Path publicFile = configDir.resolve(PUBLIC_KEY_FILE_NAME);
        String recorded = readIfPresent(publicFile);
        if (publicKey == null || publicKey.equals(recorded)) {
            return;
        }
        if (isForeign(recorded)) {
            warnings.add(PUBLIC_KEY_FILE_NAME + " contains something other than a public key and was left alone. Move "
                + "it away, so that the mod can keep the public key of this server there");
            return;
        }
        PrivateFiles.write(publicFile, publicKey + "\n");
    }

    /** Whether the public key file has content that this class did not write. */
    private static boolean isForeign(String recorded) {
        return recorded != null && !recorded.isEmpty() && !ClientConfig.isKey(recorded);
    }

    /** Equivalent to {@code wg genkey}. */
    private static String generate() {
        byte[] key = new byte[KEY_BYTES];
        new SecureRandom().nextBytes(key);
        key[0] &= (byte) 248;
        key[31] = (byte) ((key[31] & 127) | 64);
        return Base64.getEncoder().encodeToString(key);
    }

    /**
     * Equivalent to {@code wg pubkey}. Java 17 has no direct call for this, but a public key is by definition the
     * X25519 function of the private key and the base point 9 (RFC 7748, section 6.1).
     */
    static String derive(String privateKey) throws ConfigIssueException {
        try {
            KeyFactory keys = KeyFactory.getInstance("X25519");
            PrivateKey scalar = keys.generatePrivate(
                new XECPrivateKeySpec(NamedParameterSpec.X25519, Base64.getDecoder().decode(privateKey))
            );
            PublicKey basePoint = keys.generatePublic(
                new XECPublicKeySpec(NamedParameterSpec.X25519, BigInteger.valueOf(9))
            );
            KeyAgreement agreement = KeyAgreement.getInstance("X25519");
            agreement.init(scalar);
            agreement.doPhase(basePoint, true);
            return Base64.getEncoder().encodeToString(agreement.generateSecret());
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new ConfigIssueException(
                "this Java runtime cannot create WireGuard keys (no X25519). Set [Interface] PrivateKey to a key made "
                    + "with 'wg genkey', or use a full Java runtime"
            );
        }
    }

    /** A key that was copied here, for example from a backup, may be readable by other users. */
    private static void restrictPermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        } catch (IOException | UnsupportedOperationException | SecurityException ignored) {
            // Best effort: the file may belong to another user or be on a file system without POSIX permissions.
        }
    }

    /** Only a file that certainly does not exist counts as absent; any other failure must not lead to a new key. */
    private static String readIfPresent(Path file) throws IOException {
        PrivateFiles.rejectSymlink(file, file.getFileName().toString());
        try {
            String text = new String(PrivateFiles.read(file), StandardCharsets.UTF_8);
            return (text.startsWith("\uFEFF") ? text.substring(1) : text).strip();
        } catch (NoSuchFileException e) {
            return null;
        }
    }
}
