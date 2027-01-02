package com.github.ike2117.wireguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class TunnelRttChannelTest {
    private static Throwable failure(CompletableFuture<List<TunnelRtt>> measurement) {
        return assertThrows(ExecutionException.class, () -> measurement.get(5, TimeUnit.SECONDS)).getCause();
    }

    @Test
    void stuckProcessBlocksNeitherCallersNorCloseNorPilesUpThreads() throws Exception {
        CountDownLatch unblock = new CountDownLatch(1);
        CountDownLatch blocked = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        TunnelRttChannel channel = new TunnelRttChannel(new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new AssertionError("writes whole requests");
            }

            @Override
            public void write(byte[] request, int offset, int length) {
                writes.incrementAndGet();
                blocked.countDown();
                try {
                    unblock.await(); // like a full pipe
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        try {
            assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
                CompletableFuture<List<TunnelRtt>> first = channel.measure();
                assertFalse(first.isDone());
                blocked.await();
                channel.close();
                assertEquals("wireproxy stopped", failure(first).getMessage());
                for (int i = 0; i < 3; i++) {
                    assertInstanceOf(TimeoutException.class, failure(channel.measure()));
                }
            });
            assertEquals(1, writes.get());
        } finally {
            unblock.countDown();
        }
    }

    @Test
    void answerWithoutPeersIsAFailureAndNotReused() {
        TunnelRttChannel channel = new TunnelRttChannel(OutputStream.nullOutputStream());
        CompletableFuture<List<TunnelRtt>> empty = channel.measure();
        assertTrue(channel.accept("rtt 1 done"));
        assertEquals("wireproxy reported no peers", failure(empty).getMessage());
        assertFalse(channel.accept("something else"));
    }

    @Test
    void peerWithTheOwnKeyIsNotCalledUnreachable() throws Exception {
        TunnelRttChannel channel = new TunnelRttChannel(OutputStream.nullOutputStream());
        CompletableFuture<List<TunnelRtt>> measurement = channel.measure();
        assertTrue(channel.accept("rtt 1 ignored peer(a)"));
        assertTrue(channel.accept("rtt 1 done"));
        TunnelRtt result = measurement.get().get(0);
        assertEquals(TunnelRtt.Kind.IGNORED, result.kind());
        assertEquals("not measured", result.rtt());
        assertEquals("peer has this server's own key", result.detail());
    }

    @Test
    void reusedHandshakeGetsOlder() throws Exception {
        TunnelRttChannel channel = new TunnelRttChannel(OutputStream.nullOutputStream());
        CompletableFuture<List<TunnelRtt>> first = channel.measure();
        assertTrue(channel.accept("rtt 1 handshake peer(a) 19.5 4.500"));
        assertTrue(channel.accept("rtt 1 done"));
        assertTrue(first.isDone());
        Thread.sleep(600);
        CompletableFuture<List<TunnelRtt>> reused = channel.measure();
        assertSame(first, reused);
        String result = reused.get().get(0).detail();
        assertTrue(result.matches("handshake, [5-9]s ago"), result);
    }
}
