package com.github.ike2117.wireguard.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.binary.HostPlatform;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PrivateFilesTest {
    @TempDir
    Path tempDir;

    private interface Creator {
        void create(Path target, String content) throws IOException;
    }

    /** Covers hard links and the fallback for file systems without them. */
    @Test
    void onlyOneOfManyConcurrentCreatorsWins() throws Exception {
        int writers = 8;
        ExecutorService pool = Executors.newFixedThreadPool(writers);
        try {
            for (Creator creator : List.<Creator>of(PrivateFiles::create, PrivateFiles::createWithoutLink)) {
                for (int round = 0; round < 50; round++) {
                    Path target = Files.createTempDirectory(tempDir, "r").resolve("file");
                    CyclicBarrier barrier = new CyclicBarrier(writers);
                    List<Future<String>> results = new ArrayList<>();
                    for (int i = 0; i < writers; i++) {
                        String content = "writer " + i;
                        results.add(pool.submit(() -> {
                            barrier.await();
                            try {
                                creator.create(target, content);
                                return content;
                            } catch (FileAlreadyExistsException e) {
                                return null;
                            }
                        }));
                    }
                    List<String> winners = new ArrayList<>();
                    for (Future<String> result : results) {
                        if (result.get() != null) {
                            winners.add(result.get());
                        }
                    }
                    assertEquals(List.of(Files.readString(target)), winners);
                    if (HostPlatform.detect().isPosix()) {
                        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(target)));
                    }
                    try (var files = Files.list(target.getParent())) {
                        assertEquals(1, files.count());
                    }
                }
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void keepsAnEditMadeWhileTheReplacementWasWritten() throws Exception {
        Path target = tempDir.resolve("file");
        Files.writeString(target, "old");
        byte[] expected = "old".getBytes(StandardCharsets.UTF_8);

        Path temp = PrivateFiles.prepare(target, "new");
        Files.writeString(target, "edited");
        assertFalse(PrivateFiles.replaceIfUnchanged(temp, target, expected));
        assertEquals("edited", Files.readString(target));

        Files.writeString(target, "old");
        assertTrue(PrivateFiles.replaceIfUnchanged(temp, target, expected));
        assertEquals("new", Files.readString(target));
    }
}
