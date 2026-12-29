package com.github.ike2117.wireguard.protocol;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class ReplayWindowTest {
    @Test
    void acceptsZeroOnceAndRejectsDuplicates() {
        ReplayWindow window = new ReplayWindow();
        assertTrue(window.isAcceptable(0));
        assertTrue(window.accept(0));
        assertFalse(window.isAcceptable(0));
        assertFalse(window.accept(0));
    }

    @Test
    void handlesOutOfOrderWithinWindowAndWindowEdge() {
        ReplayWindow window = new ReplayWindow();
        assertTrue(window.accept(100));
        assertTrue(window.accept(50));
        assertFalse(window.accept(50));
        assertTrue(window.accept(0));
        assertFalse(window.accept(0));

        // Advance to exactly WINDOW_SIZE
        long edge = ReplayWindow.WINDOW_SIZE;
        assertTrue(window.accept(edge));
        // diff == WINDOW_SIZE -> rejected
        assertFalse(window.isAcceptable(0));
        // diff == WINDOW_SIZE - 1 -> still inside window (1 was never accepted)
        assertTrue(window.isAcceptable(1));
        assertTrue(window.accept(1));
        assertFalse(window.accept(1));
        // 50 was already accepted earlier -> still rejected!
        assertFalse(window.accept(50));
    }

    @Test
    void largeJumpClearsEntireRingSafely() {
        ReplayWindow window = new ReplayWindow();
        assertTrue(window.accept(5));
        long big = 100_000L;
        assertTrue(window.accept(big));
        assertFalse(window.accept(5));
        assertTrue(window.accept(big - 1));
        assertTrue(window.accept(big - ReplayWindow.WINDOW_SIZE + 1));
        assertFalse(window.accept(big - ReplayWindow.WINDOW_SIZE));
    }

    @Test
    void peekDoesNotPoisonWindow() {
        ReplayWindow window = new ReplayWindow();
        assertTrue(window.accept(10));
        // Simulated forged packet with huge counter checked via isAcceptable only
        assertTrue(window.isAcceptable(1_000_000L));
        // Counter 11 must still be accepted because 1_000_000 was never committed
        assertTrue(window.accept(11));
        assertTrue(window.accept(9));
    }

    @Test
    void rejectsAtOrAboveRejectAfterMessages() {
        ReplayWindow window = new ReplayWindow();
        assertFalse(window.isAcceptable(WireGuardConstants.REJECT_AFTER_MESSAGES));
        assertFalse(window.accept(WireGuardConstants.REJECT_AFTER_MESSAGES));
        assertFalse(window.accept(-1L)); // 2^64 - 1 unsigned
        assertTrue(window.accept(WireGuardConstants.REJECT_AFTER_MESSAGES - 1));
    }
}
