package com.github.ike2117.wireguard.config;

import com.github.ike2117.wireguard.crypto.CryptoUtils;
import com.github.ike2117.wireguard.crypto.X25519;
import java.util.Base64;
import java.util.Objects;

/**
 * Validated 32-byte WireGuard key (private, public, or preshared) with Base64 encoding/decoding
 * and safe {@link #toString()} redaction.
 */
public final class WireGuardKey {
    public static final int LENGTH = X25519.KEY_SIZE;

    private final byte[] bytes;

    private WireGuardKey(byte[] bytes) {
        this.bytes = bytes;
    }

    public static WireGuardKey fromBytes(byte[] raw) {
        Objects.requireNonNull(raw, "raw");
        if (raw.length != LENGTH) {
            throw new IllegalArgumentException("WireGuard key must be 32 bytes, got: " + raw.length);
        }
        return new WireGuardKey(raw.clone());
    }

    public static WireGuardKey fromBase64(String base64) {
        Objects.requireNonNull(base64, "base64");
        String trimmed = base64.trim();
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(trimmed);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 WireGuard key", e);
        }
        if (decoded.length != LENGTH) {
            CryptoUtils.zeroize(decoded);
            throw new IllegalArgumentException(
                "WireGuard key must decode to exactly 32 bytes, got: " + decoded.length
            );
        }
        return new WireGuardKey(decoded);
    }

    public static WireGuardKey generatePrivateKey() {
        return new WireGuardKey(X25519.generatePrivateKey());
    }

    public WireGuardKey derivePublicKey() {
        return new WireGuardKey(X25519.publicKey(bytes));
    }

    public byte[] toBytes() {
        return bytes.clone();
    }

    public String toBase64() {
        return Base64.getEncoder().encodeToString(bytes);
    }

    public void zeroize() {
        CryptoUtils.zeroize(bytes);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof WireGuardKey other)) {
            return false;
        }
        return CryptoUtils.constantTimeEquals(this.bytes, other.bytes);
    }

    @Override
    public int hashCode() {
        // Avoid leaking key material via hash collisions; compute simple mix.
        int h = 1;
        for (byte b : bytes) {
            h = 31 * h + b;
        }
        return h;
    }

    @Override
    public String toString() {
        return "WireGuardKey[REDACTED]";
    }
}
