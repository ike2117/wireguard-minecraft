package com.github.ike2117.wireguard.protocol;

import com.github.ike2117.wireguard.crypto.CryptoUtils;

/**
 * Ephemeral state carried between Handshake Initiation (Type 1) and Handshake Response (Type 2).
 */
public final class HandshakeState {
    private final byte[] chainingKey;
    private final byte[] hash;
    private final byte[] ephemeralPrivate;
    private final byte[] ephemeralPublic;
    private final int localIndex;
    private final int remoteIndex;
    private final byte[] lastMac1;
    private final long createdAtNanos;

    HandshakeState(
        byte[] chainingKey,
        byte[] hash,
        byte[] ephemeralPrivate,
        byte[] ephemeralPublic,
        int localIndex,
        int remoteIndex,
        byte[] lastMac1
    ) {
        this.chainingKey = chainingKey;
        this.hash = hash;
        this.ephemeralPrivate = ephemeralPrivate;
        this.ephemeralPublic = ephemeralPublic;
        this.localIndex = localIndex;
        this.remoteIndex = remoteIndex;
        this.lastMac1 = lastMac1;
        this.createdAtNanos = System.nanoTime();
    }

    byte[] chainingKey() {
        return chainingKey;
    }

    byte[] hash() {
        return hash;
    }

    byte[] ephemeralPrivate() {
        return ephemeralPrivate;
    }

    byte[] ephemeralPublic() {
        return ephemeralPublic;
    }

    public int localIndex() {
        return localIndex;
    }

    public int remoteIndex() {
        return remoteIndex;
    }

    public byte[] lastMac1() {
        return lastMac1 == null ? null : lastMac1.clone();
    }

    public long createdAtNanos() {
        return createdAtNanos;
    }

    public void zeroize() {
        CryptoUtils.zeroize(chainingKey, hash, ephemeralPrivate, ephemeralPublic, lastMac1);
    }
}
