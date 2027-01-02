package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passes the stderr of one {@code wireproxy} process, which is all of its output, on to the server log.
 *
 * <p>The {@code DEBUG:} lines of wireguard-go are hidden unless {@code debug} is set: there are several per minute
 * and per peer. It reports failed handshakes only there, though, so changes between "connected" and "failing" are
 * always logged, once each.
 *
 * <p>The time between the two lines of a handshake is also an estimate of the round-trip time to the peer, the only
 * one available for binaries without {@link TunnelRttChannel#FLAG}. It is the time at which this JVM reads them, so
 * both can arrive at once after a pause.
 */
final class WireProxyLog {
    private static final String DEBUG_PREFIX = WireProxyManager.LOG_PREFIX + "DEBUG: ";

    /** Groups: abbreviated peer name, message. The messages are those of wireguard-go's device package. */
    private static final Pattern HANDSHAKE = Pattern.compile(
        "(peer\\([^)]*\\)) - (Handshake did not complete after .*|Sending handshake initiation"
            + "|Received handshake response)$"
    );

    private final WireGuardLogger logger;
    private final boolean debug;
    /** Whether the last handshake with a peer succeeded. Only used by the thread that reads stderr. */
    private final Map<String, Boolean> connected = new HashMap<>();
    /** When the unanswered handshake with a peer was sent. Only used by the thread that reads stderr. */
    private final Map<String, Long> sentNanos = new HashMap<>();
    /** Guarded by itself. */
    private final Map<String, Handshake> handshakes = new TreeMap<>();

    private record Handshake(long rttNanos, long doneNanos) {}

    WireProxyLog(WireGuardLogger logger, boolean debug) {
        this.logger = logger;
        this.debug = debug;
    }

    /** @param line with prefix, already redacted */
    void stderr(String line) {
        if (!line.startsWith(DEBUG_PREFIX)) {
            logger.warn(line);
            return;
        }
        if (debug) {
            logger.info(line);
        }
        Matcher handshake = HANDSHAKE.matcher(line);
        if (!handshake.find()) {
            return;
        }
        String peer = handshake.group(1);
        if (handshake.group(2).startsWith("Sending")) {
            sentNanos.put(peer, System.nanoTime());
            return;
        }
        boolean success = handshake.group(2).startsWith("Received");
        Long sent = sentNanos.remove(peer);
        if (success && sent != null) {
            long now = System.nanoTime();
            synchronized (handshakes) {
                handshakes.put(peer, new Handshake(now - sent, now));
            }
        }
        Boolean before = connected.put(peer, success);
        if (before != null && before == success) {
            return;
        }
        if (success) {
            logger.info(WireProxyManager.LOG_PREFIX + peer + " - WireGuard handshake completed, the tunnel is connected");
        } else {
            logger.warn(
                WireProxyManager.LOG_PREFIX + peer + " - WireGuard handshake did not complete, still retrying. Check that "
                    + "the remote side is running, that [Peer] PublicKey and Endpoint are right, and that the remote "
                    + "side has the public key of this server"
            );
        }
    }

    /** The last handshake with each peer that this side started. It starts one about every 2 minutes. */
    List<TunnelRtt> handshakeRtts() {
        List<TunnelRtt> rtts = new ArrayList<>();
        synchronized (handshakes) {
            handshakes.forEach((peer, handshake) -> rtts.add(TunnelRttChannel.estimate(
                peer,
                handshake.rttNanos() / 1e6,
                handshake.doneNanos()
            )));
        }
        return rtts;
    }
}
