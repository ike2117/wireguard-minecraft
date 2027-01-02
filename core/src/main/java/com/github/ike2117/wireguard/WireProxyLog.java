package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passes the stderr of one {@code wireproxy} process, which is all of its output, on to the server log.
 *
 * <p>The {@code DEBUG:} lines of wireguard-go are hidden unless {@code debug} is set: there are several per minute
 * and per peer. It reports failed handshakes only there, though, so changes between "connected" and "failing" are
 * always logged, once each.
 */
final class WireProxyLog {
    private static final String DEBUG_PREFIX = WireProxyManager.LOG_PREFIX + "DEBUG: ";

    /** Groups: abbreviated peer name, message. The messages are those of wireguard-go's timers.go and receive.go. */
    private static final Pattern HANDSHAKE = Pattern.compile(
        "(peer\\([^)]*\\)) - (Handshake did not complete after .*|Received handshake response)$"
    );

    private final WireGuardLogger logger;
    private final boolean debug;
    /** Whether the last handshake with a peer succeeded. Only used by the thread that reads stderr. */
    private final Map<String, Boolean> connected = new HashMap<>();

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
        boolean success = handshake.group(2).startsWith("Received");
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
}
