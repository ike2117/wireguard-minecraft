package com.github.ike2117.wireguard;

import java.util.concurrent.TimeUnit;

/**
 * Round-trip time to one WireGuard peer.
 *
 * @param kind how it was measured
 * @param peer abbreviated public key, as in the log of wireproxy
 * @param rtt the measured time
 * @param source how it was measured, in words
 * @param handshakeNanos {@link System#nanoTime()} at the end of the measured handshake, or {@code null} if it was none
 */
public record TunnelRtt(Kind kind, String peer, String rtt, String source, Long handshakeNanos) {
    public enum Kind {
        PING,
        HANDSHAKE,
        /** From a handshake in the past, which does not tell whether the peer is connected now. */
        ESTIMATE,
        UNREACHABLE,
        /** Not measured: WireGuard ignores a peer that has the public key of this server. */
        IGNORED
    }

    /**
     * How the time was measured, as text for admins: it can name an address inside the tunnel, but never an endpoint or
     * a full key. It includes the current age of a handshake, so get it right before showing it.
     */
    public String detail() {
        long seconds = handshakeAgeSeconds();
        return source + (seconds > 0 ? ", " + duration(seconds) + " ago" : "");
    }

    /** Zero if the time is not about a handshake. */
    public long handshakeAgeSeconds() {
        return handshakeNanos == null ? 0 : TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - handshakeNanos);
    }

    /** {@code 5s}, {@code 2m 5s}, {@code 3h 14m} or {@code 2d 4h}. */
    public static String duration(long seconds) {
        if (seconds < 60) {
            return seconds + "s";
        }
        if (seconds < 3600) {
            return seconds / 60 + "m " + seconds % 60 + "s";
        }
        return seconds < 86400
            ? seconds / 3600 + "h " + seconds % 3600 / 60 + "m"
            : seconds / 86400 + "d " + seconds % 86400 / 3600 + "h";
    }
}
