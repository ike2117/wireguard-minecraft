package com.github.ike2117.wireguard.protocol;

import com.github.ike2117.wireguard.crypto.ChaCha20Poly1305;
import com.github.ike2117.wireguard.crypto.CryptoUtils;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Active symmetric WireGuard transport session derived from a completed {@code Noise_IKpsk2} handshake.
 */
public final class TransportSession {
    private static final byte[] EMPTY_AAD = new byte[0];

    private final byte[] sendingKey;
    private final byte[] receivingKey;
    private final int localIndex;
    private final int remoteIndex;
    private final boolean initiator;
    private final long createdAtNanos;
    private final AtomicLong sendingCounter = new AtomicLong(0);
    private final ReplayWindow replayWindow = new ReplayWindow();
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public TransportSession(
        byte[] sendingKey,
        byte[] receivingKey,
        int localIndex,
        int remoteIndex,
        boolean initiator
    ) {
        this.sendingKey = sendingKey.clone();
        this.receivingKey = receivingKey.clone();
        this.localIndex = localIndex;
        this.remoteIndex = remoteIndex;
        this.initiator = initiator;
        this.createdAtNanos = System.nanoTime();
    }

    public int localIndex() {
        return localIndex;
    }

    public int remoteIndex() {
        return remoteIndex;
    }

    public boolean isInitiator() {
        return initiator;
    }

    public long createdAtNanos() {
        return createdAtNanos;
    }

    public long ageSeconds() {
        return TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - createdAtNanos);
    }

    public long sentPacketCount() {
        return sendingCounter.get();
    }

    public boolean needsRekey() {
        if (closed.get()) {
            return true;
        }
        if (Long.compareUnsigned(sendingCounter.get(), WireGuardConstants.REKEY_AFTER_MESSAGES) >= 0) {
            return true;
        }
        return initiator && ageSeconds() >= WireGuardConstants.REKEY_AFTER_TIME_SECONDS;
    }

    public boolean isExpired() {
        if (closed.get()) {
            return true;
        }
        if (Long.compareUnsigned(sendingCounter.get(), WireGuardConstants.REJECT_AFTER_MESSAGES) >= 0) {
            return true;
        }
        return ageSeconds() >= WireGuardConstants.REJECT_AFTER_TIME_SECONDS;
    }

    /**
     * Encrypts an outgoing payload into a WireGuard Transport Data (Type 4) packet with 16-byte padding alignment.
     * Pass an empty array to produce a WireGuard keepalive packet.
     */
    public byte[] encryptTransport(byte[] payload) throws GeneralSecurityException {
        if (isExpired()) {
            throw new GeneralSecurityException("Transport session has expired or been closed");
        }
        long counter = sendingCounter.getAndIncrement();
        if (Long.compareUnsigned(counter, WireGuardConstants.REJECT_AFTER_MESSAGES) >= 0) {
            throw new GeneralSecurityException("Transport sending counter exhausted");
        }

        byte[] padded = padPayload(payload == null ? EMPTY_AAD : payload);
        byte[] ciphertext = ChaCha20Poly1305.encrypt(sendingKey, counter, padded, EMPTY_AAD);

        byte[] packet = new byte[WireGuardConstants.TRANSPORT_HEADER_SIZE + ciphertext.length];
        packet[0] = WireGuardConstants.MSG_TRANSPORT_DATA;
        CryptoUtils.putIntLE(packet, 4, remoteIndex);
        CryptoUtils.putLongLE(packet, 8, counter);
        System.arraycopy(ciphertext, 0, packet, WireGuardConstants.TRANSPORT_HEADER_SIZE, ciphertext.length);
        return packet;
    }

    /**
     * Decrypts a WireGuard Transport Data (Type 4) packet, validates the anti-replay window after AEAD
     * authentication, and trims trailing WireGuard padding for valid IPv4/IPv6 payloads.
     */
    public byte[] decryptTransport(byte[] packet, int offset, int length) throws GeneralSecurityException {
        byte[] raw = decryptTransportRaw(packet, offset, length);
        return trimIpPadding(raw);
    }

    /**
     * Decrypts a WireGuard Transport Data (Type 4) packet and returns the raw (padded) plaintext bytes.
     */
    public byte[] decryptTransportRaw(byte[] packet, int offset, int length) throws GeneralSecurityException {
        if (isExpired()) {
            throw new GeneralSecurityException("Transport session has expired or been closed");
        }
        if (packet == null || offset < 0 || length < WireGuardConstants.TRANSPORT_MIN_SIZE
            || offset + length > packet.length) {
            throw new GeneralSecurityException("Invalid transport packet length: " + length);
        }
        if (packet[offset] != WireGuardConstants.MSG_TRANSPORT_DATA
            || packet[offset + 1] != 0 || packet[offset + 2] != 0 || packet[offset + 3] != 0) {
            throw new GeneralSecurityException("Invalid transport packet header");
        }

        int receiverIndex = CryptoUtils.getIntLE(packet, offset + 4);
        if (receiverIndex != localIndex) {
            throw new GeneralSecurityException("Transport receiver index mismatch");
        }

        long counter = CryptoUtils.getLongLE(packet, offset + 8);
        if (!replayWindow.isAcceptable(counter)) {
            throw new GeneralSecurityException("Replay or out-of-window transport counter: " + Long.toUnsignedString(counter));
        }

        int cipherLen = length - WireGuardConstants.TRANSPORT_HEADER_SIZE;
        byte[] ciphertext = Arrays.copyOfRange(
            packet,
            offset + WireGuardConstants.TRANSPORT_HEADER_SIZE,
            offset + WireGuardConstants.TRANSPORT_HEADER_SIZE + cipherLen
        );
        byte[] plaintext = ChaCha20Poly1305.decrypt(receivingKey, counter, ciphertext, EMPTY_AAD);

        if (!replayWindow.accept(counter)) {
            throw new GeneralSecurityException("Concurrent duplicate transport counter: " + Long.toUnsignedString(counter));
        }
        return plaintext;
    }

    static byte[] padPayload(byte[] payload) {
        if (payload.length == 0) {
            return EMPTY_AAD;
        }
        int paddedLen = ((payload.length + WireGuardConstants.TRANSPORT_PADDING_MULTIPLE - 1)
            / WireGuardConstants.TRANSPORT_PADDING_MULTIPLE)
            * WireGuardConstants.TRANSPORT_PADDING_MULTIPLE;
        if (paddedLen == payload.length) {
            return payload;
        }
        return Arrays.copyOf(payload, paddedLen);
    }

    /**
     * Strips trailing zero padding added by WireGuard when the inner payload is an IPv4 or IPv6 packet.
     * Non-IP payloads (e.g., synthetic unit test buffers) are returned untouched.
     */
    static byte[] trimIpPadding(byte[] decrypted) {
        if (decrypted.length == 0) {
            return decrypted;
        }
        int version = (decrypted[0] >>> 4) & 0x0F;
        if (version == 4 && decrypted.length >= 20) {
            int totalLength = ((decrypted[2] & 0xFF) << 8) | (decrypted[3] & 0xFF);
            if (totalLength >= 20 && totalLength <= decrypted.length) {
                return totalLength == decrypted.length ? decrypted : Arrays.copyOf(decrypted, totalLength);
            }
        } else if (version == 6 && decrypted.length >= 40) {
            int payloadLength = ((decrypted[4] & 0xFF) << 8) | (decrypted[5] & 0xFF);
            int totalLength = 40 + payloadLength;
            if (totalLength <= decrypted.length) {
                return totalLength == decrypted.length ? decrypted : Arrays.copyOf(decrypted, totalLength);
            }
        }
        return decrypted;
    }

    public void zeroize() {
        if (closed.compareAndSet(false, true)) {
            CryptoUtils.zeroize(sendingKey, receivingKey);
            replayWindow.reset();
        }
    }
}
