package com.github.ike2117.wireguard.protocol;

import com.github.ike2117.wireguard.crypto.Blake2s;
import java.nio.charset.StandardCharsets;

/**
 * Protocol constants defined by the WireGuard specification.
 */
public final class WireGuardConstants {
    public static final byte MSG_HANDSHAKE_INITIATION = 1;
    public static final byte MSG_HANDSHAKE_RESPONSE = 2;
    public static final byte MSG_COOKIE_REPLY = 3;
    public static final byte MSG_TRANSPORT_DATA = 4;

    public static final int HANDSHAKE_INITIATION_SIZE = 148;
    public static final int HANDSHAKE_RESPONSE_SIZE = 92;
    public static final int COOKIE_REPLY_SIZE = 64;
    public static final int TRANSPORT_HEADER_SIZE = 16;
    public static final int TRANSPORT_MIN_SIZE = TRANSPORT_HEADER_SIZE + 16; // header + Poly1305 tag

    public static final int COOKIE_SIZE = 16;
    public static final int MAC_SIZE = 16;
    public static final int TRANSPORT_PADDING_MULTIPLE = 16;

    public static final byte[] CONSTRUCTION =
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".getBytes(StandardCharsets.US_ASCII);
    public static final byte[] IDENTIFIER =
        "WireGuard v1 zx2c4 Jason@zx2c4.com".getBytes(StandardCharsets.US_ASCII);
    public static final byte[] LABEL_MAC1 =
        "mac1----".getBytes(StandardCharsets.US_ASCII);
    public static final byte[] LABEL_COOKIE =
        "cookie--".getBytes(StandardCharsets.US_ASCII);

    /**
     * {@code C_0 = Hash(CONSTRUCTION)}
     */
    private static final byte[] INITIAL_CHAINING_KEY = Blake2s.hash(CONSTRUCTION);

    /**
     * {@code H_0 = Hash(C_0 || IDENTIFIER)}
     */
    private static final byte[] INITIAL_HASH = Blake2s.hash(INITIAL_CHAINING_KEY, IDENTIFIER);

    /**
     * Initiator starts rekeying after sending 2^60 transport messages.
     */
    public static final long REKEY_AFTER_MESSAGES = 1L << 60;

    /**
     * Unsigned 64-bit limit {@code 2^64 - 2^13 - 1}; packets at or above this counter are rejected.
     */
    public static final long REJECT_AFTER_MESSAGES = -1L - (1L << 13);

    public static final long REKEY_AFTER_TIME_SECONDS = 120;
    public static final long REJECT_AFTER_TIME_SECONDS = 180;
    public static final long REKEY_ATTEMPT_TIME_SECONDS = 90;
    public static final long REKEY_TIMEOUT_SECONDS = 5;
    public static final long KEEPALIVE_TIMEOUT_SECONDS = 10;
    public static final long COOKIE_LIFETIME_SECONDS = 120;

    private WireGuardConstants() {}

    public static byte[] initialChainingKey() {
        return INITIAL_CHAINING_KEY.clone();
    }

    public static byte[] initialHash() {
        return INITIAL_HASH.clone();
    }
}
