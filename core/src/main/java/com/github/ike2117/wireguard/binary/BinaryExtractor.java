package com.github.ike2117.wireguard.binary;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.Set;

/**
 * Extracts and SHA-256 verifies the bundled {@code wireproxy} executable for the detected host platform.
 */
public final class BinaryExtractor {
    private static final int BUFFER_SIZE = 8192;
    private static final Set<PosixFilePermission> EXECUTABLE_PERMS =
        PosixFilePermissions.fromString("rwxr-xr-x");
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    @FunctionalInterface
    public interface ResourceProvider {
        InputStream open(String resourcePath) throws IOException;
    }

    public record ExtractionResult(Path binaryPath, String sha256Hex, boolean extracted) {}

    private final ResourceProvider resourceProvider;

    public BinaryExtractor() {
        this(BinaryExtractor.class::getResourceAsStream);
    }

    public BinaryExtractor(ResourceProvider resourceProvider) {
        this.resourceProvider = Objects.requireNonNull(resourceProvider, "resourceProvider");
    }

    /**
     * Ensures {@code <configDir>/bin/<wireproxy>} exists and matches the bundled resource SHA-256 checksum.
     * Skips re-extraction when the existing binary already matches.
     */
    public ExtractionResult extractIfNeeded(Path configDir, HostPlatform platform) throws IOException {
        Objects.requireNonNull(configDir, "configDir");
        Objects.requireNonNull(platform, "platform");

        String resourcePath = platform.resourcePath();
        String expectedSha256;
        try (InputStream probe = resourceProvider.open(resourcePath)) {
            if (probe == null) {
                throw new IOException(
                    "Bundled wireproxy binary not found at classpath resource '" + resourcePath
                        + "'. Rebuild with '-PbundleWireProxy=true' (or run './gradlew fetchWireProxyBinaries'), "
                        + "or set WIREPROXY_BIN to an external wireproxy executable."
                );
            }
            expectedSha256 = sha256(probe);
        }
        verifyBundledChecksum(resourcePath, expectedSha256);

        Path target = configDir.resolve(platform.relativeTargetPath());
        if (Files.isRegularFile(target)) {
            String existingSha256 = sha256(target);
            if (expectedSha256.equalsIgnoreCase(existingSha256)) {
                applyExecutablePermissions(target, platform);
                return new ExtractionResult(target, expectedSha256, false);
            }
        }

        Path binDir = target.getParent();
        Files.createDirectories(binDir);
        Path tempFile = Files.createTempFile(binDir, platform.binaryName() + ".", ".tmp");
        try {
            String writtenSha256;
            try (InputStream in = resourceProvider.open(resourcePath)) {
                if (in == null) {
                    throw new IOException("Bundled wireproxy resource disappeared: " + resourcePath);
                }
                writtenSha256 = copyAndHash(in, tempFile);
            }
            if (!expectedSha256.equalsIgnoreCase(writtenSha256)) {
                throw new IOException(
                    "SHA-256 verification failed during extraction: expected " + expectedSha256
                        + " but wrote " + writtenSha256
                );
            }
            applyExecutablePermissions(tempFile, platform);
            moveReplacing(tempFile, target);
            applyExecutablePermissions(target, platform);
            writeChecksumSidecar(target, expectedSha256);
            return new ExtractionResult(target, expectedSha256, true);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tempFile);
            throw e;
        }
    }

    /** Rejects a bundled binary that does not match the checksum recorded for it at build time. */
    private void verifyBundledChecksum(String resourcePath, String actualSha256) throws IOException {
        try (InputStream in = resourceProvider.open(resourcePath + ".sha256")) {
            if (in == null) {
                return;
            }
            String recorded = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim().split("\\s+", 2)[0];
            if (!recorded.equalsIgnoreCase(actualSha256)) {
                throw new IOException(
                    "SHA-256 verification failed for bundled " + resourcePath + ": expected " + recorded
                        + " but found " + actualSha256
                );
            }
        }
    }

    private static void applyExecutablePermissions(Path file, HostPlatform platform) throws IOException {
        if (!platform.isPosix()) {
            return;
        }
        try {
            Files.setPosixFilePermissions(file, EXECUTABLE_PERMS);
        } catch (UnsupportedOperationException e) {
            // Non-POSIX filesystem (e.g., WSL/mounted FAT); fall back to java.io.File flag.
            file.toFile().setExecutable(true, false);
        }
    }

    private static void moveReplacing(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void writeChecksumSidecar(Path binaryPath, String sha256Hex) {
        Path sidecar = binaryPath.resolveSibling(binaryPath.getFileName().toString() + ".sha256");
        try {
            Files.writeString(
                sidecar,
                sha256Hex + "  " + binaryPath.getFileName() + "\n",
                StandardCharsets.UTF_8
            );
        } catch (IOException ignored) {
            // Sidecar is informational; primary verification always hashes the binary itself.
        }
    }

    private static String copyAndHash(InputStream in, Path dest) throws IOException {
        MessageDigest digest = newSha256();
        byte[] buf = new byte[BUFFER_SIZE];
        try (OutputStream out = Files.newOutputStream(dest)) {
            int read;
            while ((read = in.read(buf)) != -1) {
                digest.update(buf, 0, read);
                out.write(buf, 0, read);
            }
        }
        return toHex(digest.digest());
    }

    public static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return sha256(in);
        }
    }

    public static String sha256(InputStream in) throws IOException {
        MessageDigest digest = newSha256();
        byte[] buf = new byte[BUFFER_SIZE];
        int read;
        while ((read = in.read(buf)) != -1) {
            digest.update(buf, 0, read);
        }
        return toHex(digest.digest());
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 MessageDigest not available", e);
        }
    }

    private static String toHex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX[v >>> 4];
            chars[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(chars);
    }
}
