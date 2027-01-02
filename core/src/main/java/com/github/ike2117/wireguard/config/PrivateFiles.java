package com.github.ike2117.wireguard.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Set;

/**
 * Writes files that other users can never read: on POSIX file systems they are {@code 0600} before any content
 * is written. Symbolic links are refused.
 */
final class PrivateFiles {
    private PrivateFiles() {}

    static void rejectSymlink(Path path, String description) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("Refusing to use symbolic link for " + description + ": " + path.toAbsolutePath());
        }
    }

    /** Reads a regular file only: opening a named pipe, for example, would block until something writes to it. */
    static byte[] read(Path file) throws IOException {
        if (!Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isRegularFile()) {
            throw new IOException(file.getFileName() + " must be a regular file");
        }
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return in.readAllBytes();
        }
    }

    /** Atomically creates or replaces {@code target}. */
    static void write(Path target, String content) throws IOException {
        Path temp = prepare(target, content);
        try {
            replace(temp, target);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * Creates {@code target} and never replaces a file, not even one that another process creates at the same time.
     *
     * @throws FileAlreadyExistsException if there is one
     */
    static void create(Path target, String content) throws IOException {
        Path temp = prepare(target, content);
        try {
            // Unlike a move, which checks first and then replaces, this fails atomically and publishes a whole file.
            Files.createLink(target, temp);
        } catch (FileAlreadyExistsException e) {
            throw e;
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            createWithoutLink(target, content);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /** For file systems without hard links: just as exclusive, but a crash can leave an incomplete file. */
    static void createWithoutLink(Path target, String content) throws IOException {
        Set<OpenOption> options = Set.of(StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW);
        FileChannel created;
        try {
            created = FileChannel.open(
                target, options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            );
        } catch (UnsupportedOperationException e) {
            created = FileChannel.open(target, options);
        }
        try (FileChannel out = created) {
            writeAndSync(out, content);
        } catch (IOException e) {
            Files.deleteIfExists(target);
            throw e;
        }
    }

    /** Writes a complete temporary file next to {@code target}. The caller has to publish or delete it. */
    static Path prepare(Path target, String content) throws IOException {
        rejectSymlink(target, target.getFileName().toString());
        Path temp = Files.createTempFile(target.getParent(), ".wireproxy-", ".tmp");
        try (FileChannel out = FileChannel.open(temp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            writeAndSync(out, content);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(temp);
            throw e;
        }
        return temp;
    }

    /**
     * Publishes {@code temp}, with the permissions of {@code target}, only if {@code target} still has the
     * {@code expected} content. This is checked last, after all slow work, so that no edit is lost.
     */
    static boolean replaceIfUnchanged(Path temp, Path target, byte[] expected) throws IOException {
        try {
            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(target, LinkOption.NOFOLLOW_LINKS);
            Files.setPosixFilePermissions(temp, permissions);
        } catch (UnsupportedOperationException ignored) {
            // No POSIX permissions here.
        }
        if (!Arrays.equals(read(target), expected)) {
            return false;
        }
        replace(temp, target);
        return true;
    }

    private static void replace(Path temp, Path target) throws IOException {
        rejectSymlink(target, target.getFileName().toString());
        try {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void writeAndSync(FileChannel out, String content) throws IOException {
        ByteBuffer bytes = ByteBuffer.wrap(content.getBytes(StandardCharsets.UTF_8));
        while (bytes.hasRemaining()) {
            out.write(bytes);
        }
        out.force(true);
    }
}
