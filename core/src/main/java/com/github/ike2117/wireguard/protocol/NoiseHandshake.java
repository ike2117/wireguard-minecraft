package com.github.ike2117.wireguard.protocol;

import com.github.ike2117.wireguard.crypto.Blake2s;
import com.github.ike2117.wireguard.crypto.ChaCha20Poly1305;
import com.github.ike2117.wireguard.crypto.CryptoUtils;
import com.github.ike2117.wireguard.crypto.Hkdf;
import com.github.ike2117.wireguard.crypto.Tai64n;
import com.github.ike2117.wireguard.crypto.X25519;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Complete implementation of WireGuard's {@code Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s} handshake
 * (Message Types 1, 2, and 3).
 */
public final class NoiseHandshake {
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final byte[] EMPTY = new byte[0];
    private static final byte[] ZERO_PSK = new byte[32];

    private NoiseHandshake() {}

    public record InitiationResult(byte[] packet, HandshakeState state) {}

    public record ConsumedInitiation(
        HandshakeState state,
        byte[] remoteStaticPublic,
        byte[] timestamp,
        byte[] mac1
    ) {}

    public record ResponseResult(byte[] packet, TransportSession session) {}

    /**
     * Creates a 148-byte Handshake Initiation (Type 1) packet and associated initiator {@link HandshakeState}.
     */
    public static InitiationResult createInitiation(
        byte[] localStaticPrivate,
        byte[] localStaticPublic,
        byte[] remoteStaticPublic,
        int localIndex,
        byte[] cookie
    ) throws GeneralSecurityException {
        byte[] chainingKey = WireGuardConstants.initialChainingKey();
        byte[] hash = mixHash(WireGuardConstants.initialHash(), remoteStaticPublic);

        byte[] ephPriv = X25519.generatePrivateKey();
        byte[] ephPub = X25519.publicKey(ephPriv);

        byte[] dhEs = null;
        byte[] dhSs = null;
        byte[] key1 = null;
        byte[] key2 = null;
        byte[] mac1Key = null;

        try {
            chainingKey = kdf1AndZeroPrev(chainingKey, ephPub);
            hash = mixHashAndZeroPrev(hash, ephPub);

            dhEs = X25519.dh(ephPriv, remoteStaticPublic);
            byte[][] kdfEs = Hkdf.kdf2(chainingKey, dhEs);
            CryptoUtils.zeroize(chainingKey);
            chainingKey = kdfEs[0];
            key1 = kdfEs[1];

            byte[] encryptedStatic = ChaCha20Poly1305.encrypt(key1, 0L, localStaticPublic, hash);
            hash = mixHashAndZeroPrev(hash, encryptedStatic);

            dhSs = X25519.dh(localStaticPrivate, remoteStaticPublic);
            byte[][] kdfSs = Hkdf.kdf2(chainingKey, dhSs);
            CryptoUtils.zeroize(chainingKey);
            chainingKey = kdfSs[0];
            key2 = kdfSs[1];

            byte[] timestamp = Tai64n.now();
            byte[] encryptedTimestamp = ChaCha20Poly1305.encrypt(key2, 0L, timestamp, hash);
            hash = mixHashAndZeroPrev(hash, encryptedTimestamp);

            byte[] packet = new byte[WireGuardConstants.HANDSHAKE_INITIATION_SIZE];
            packet[0] = WireGuardConstants.MSG_HANDSHAKE_INITIATION;
            CryptoUtils.putIntLE(packet, 4, localIndex);
            System.arraycopy(ephPub, 0, packet, 8, 32);
            System.arraycopy(encryptedStatic, 0, packet, 40, 48);
            System.arraycopy(encryptedTimestamp, 0, packet, 88, 28);

            mac1Key = Blake2s.hash(WireGuardConstants.LABEL_MAC1, remoteStaticPublic);
            byte[] mac1 = Blake2s.mac(mac1Key, Arrays.copyOf(packet, 116));
            System.arraycopy(mac1, 0, packet, 116, WireGuardConstants.MAC_SIZE);

            if (cookie != null && cookie.length == WireGuardConstants.COOKIE_SIZE) {
                byte[] mac2 = Blake2s.mac(cookie, Arrays.copyOf(packet, 132));
                System.arraycopy(mac2, 0, packet, 132, WireGuardConstants.MAC_SIZE);
            }

            HandshakeState state = new HandshakeState(
                chainingKey, hash, ephPriv, ephPub, localIndex, 0, mac1
            );
            return new InitiationResult(packet, state);
        } catch (GeneralSecurityException | RuntimeException e) {
            CryptoUtils.zeroize(chainingKey, hash, ephPriv, ephPub);
            throw e;
        } finally {
            CryptoUtils.zeroize(dhEs, dhSs, key1, key2, mac1Key);
        }
    }

    /**
     * Consumes and authenticates a 148-byte Handshake Initiation (Type 1) packet on the responder side.
     */
    public static ConsumedInitiation consumeInitiation(
        byte[] packet,
        int offset,
        int length,
        byte[] localStaticPrivate,
        byte[] localStaticPublic,
        byte[] expectedRemoteStaticPublic,
        byte[] lastAcceptedTimestamp
    ) throws GeneralSecurityException {
        if (packet == null || offset < 0 || length != WireGuardConstants.HANDSHAKE_INITIATION_SIZE
            || offset + length > packet.length) {
            throw new GeneralSecurityException("Invalid handshake initiation size: " + length);
        }
        if (packet[offset] != WireGuardConstants.MSG_HANDSHAKE_INITIATION
            || packet[offset + 1] != 0 || packet[offset + 2] != 0 || packet[offset + 3] != 0) {
            throw new GeneralSecurityException("Invalid handshake initiation header");
        }

        byte[] mac1Key = Blake2s.hash(WireGuardConstants.LABEL_MAC1, localStaticPublic);
        byte[] mac1 = Arrays.copyOfRange(packet, offset + 116, offset + 132);
        try {
            byte[] expectedMac1 = Blake2s.mac(mac1Key, Arrays.copyOfRange(packet, offset, offset + 116));
            if (!CryptoUtils.constantTimeEquals(mac1, expectedMac1)) {
                throw new GeneralSecurityException("Handshake initiation MAC1 verification failed");
            }
        } finally {
            CryptoUtils.zeroize(mac1Key);
        }

        int senderIndex = CryptoUtils.getIntLE(packet, offset + 4);
        byte[] remoteEphPub = Arrays.copyOfRange(packet, offset + 8, offset + 40);
        byte[] encryptedStatic = Arrays.copyOfRange(packet, offset + 40, offset + 88);
        byte[] encryptedTimestamp = Arrays.copyOfRange(packet, offset + 88, offset + 116);

        byte[] chainingKey = WireGuardConstants.initialChainingKey();
        byte[] hash = mixHash(WireGuardConstants.initialHash(), localStaticPublic);
        byte[] dhSe = null;
        byte[] dhSs = null;
        byte[] key1 = null;
        byte[] key2 = null;

        try {
            chainingKey = kdf1AndZeroPrev(chainingKey, remoteEphPub);
            hash = mixHashAndZeroPrev(hash, remoteEphPub);

            dhSe = X25519.dh(localStaticPrivate, remoteEphPub);
            byte[][] kdfSe = Hkdf.kdf2(chainingKey, dhSe);
            CryptoUtils.zeroize(chainingKey);
            chainingKey = kdfSe[0];
            key1 = kdfSe[1];

            byte[] remoteStaticPublic = ChaCha20Poly1305.decrypt(key1, 0L, encryptedStatic, hash);
            if (expectedRemoteStaticPublic != null
                && !CryptoUtils.constantTimeEquals(remoteStaticPublic, expectedRemoteStaticPublic)) {
                throw new GeneralSecurityException("Handshake initiation from unauthorized peer public key");
            }
            hash = mixHashAndZeroPrev(hash, encryptedStatic);

            dhSs = X25519.dh(localStaticPrivate, remoteStaticPublic);
            byte[][] kdfSs = Hkdf.kdf2(chainingKey, dhSs);
            CryptoUtils.zeroize(chainingKey);
            chainingKey = kdfSs[0];
            key2 = kdfSs[1];

            byte[] timestamp = ChaCha20Poly1305.decrypt(key2, 0L, encryptedTimestamp, hash);
            if (timestamp.length != Tai64n.LENGTH) {
                throw new GeneralSecurityException("Invalid TAI64N timestamp length: " + timestamp.length);
            }
            if (lastAcceptedTimestamp != null && !Tai64n.isAfter(timestamp, lastAcceptedTimestamp)) {
                throw new GeneralSecurityException("Replayed or stale TAI64N handshake timestamp");
            }
            hash = mixHashAndZeroPrev(hash, encryptedTimestamp);

            HandshakeState state = new HandshakeState(
                chainingKey, hash, null, remoteEphPub, 0, senderIndex, mac1
            );
            return new ConsumedInitiation(state, remoteStaticPublic, timestamp, mac1);
        } catch (GeneralSecurityException | RuntimeException e) {
            CryptoUtils.zeroize(chainingKey, hash, remoteEphPub);
            throw e;
        } finally {
            CryptoUtils.zeroize(dhSe, dhSs, key1, key2);
        }
    }

    /**
     * Creates a 92-byte Handshake Response (Type 2) packet and derives the responder {@link TransportSession}.
     * Zeroizes {@code responderState} upon completion.
     */
    public static ResponseResult createResponse(
        HandshakeState responderState,
        byte[] remoteStaticPublic,
        byte[] presharedKey,
        int localIndex,
        byte[] cookie
    ) throws GeneralSecurityException {
        byte[] psk = (presharedKey == null) ? ZERO_PSK : presharedKey;
        byte[] chainingKey = responderState.chainingKey().clone();
        byte[] hash = responderState.hash().clone();
        byte[] remoteEphPub = responderState.ephemeralPublic();
        int remoteIndex = responderState.remoteIndex();

        byte[] ephPriv = X25519.generatePrivateKey();
        byte[] ephPub = X25519.publicKey(ephPriv);
        byte[] dhEe = null;
        byte[] dhEs = null;
        byte[] tau = null;
        byte[] key = null;
        byte[] mac1Key = null;
        byte[][] transportKeys = null;

        try {
            chainingKey = kdf1AndZeroPrev(chainingKey, ephPub);
            hash = mixHashAndZeroPrev(hash, ephPub);

            dhEe = X25519.dh(ephPriv, remoteEphPub);
            chainingKey = kdf1AndZeroPrev(chainingKey, dhEe);

            dhEs = X25519.dh(ephPriv, remoteStaticPublic);
            chainingKey = kdf1AndZeroPrev(chainingKey, dhEs);

            byte[][] kdfPsk = Hkdf.kdf3(chainingKey, psk);
            CryptoUtils.zeroize(chainingKey);
            chainingKey = kdfPsk[0];
            tau = kdfPsk[1];
            key = kdfPsk[2];

            hash = mixHashAndZeroPrev(hash, tau);
            byte[] encryptedNothing = ChaCha20Poly1305.encrypt(key, 0L, EMPTY, hash);
            hash = mixHashAndZeroPrev(hash, encryptedNothing);

            byte[] packet = new byte[WireGuardConstants.HANDSHAKE_RESPONSE_SIZE];
            packet[0] = WireGuardConstants.MSG_HANDSHAKE_RESPONSE;
            CryptoUtils.putIntLE(packet, 4, localIndex);
            CryptoUtils.putIntLE(packet, 8, remoteIndex);
            System.arraycopy(ephPub, 0, packet, 12, 32);
            System.arraycopy(encryptedNothing, 0, packet, 44, 16);

            mac1Key = Blake2s.hash(WireGuardConstants.LABEL_MAC1, remoteStaticPublic);
            byte[] mac1 = Blake2s.mac(mac1Key, Arrays.copyOf(packet, 60));
            System.arraycopy(mac1, 0, packet, 60, WireGuardConstants.MAC_SIZE);

            if (cookie != null && cookie.length == WireGuardConstants.COOKIE_SIZE) {
                byte[] mac2 = Blake2s.mac(cookie, Arrays.copyOf(packet, 76));
                System.arraycopy(mac2, 0, packet, 76, WireGuardConstants.MAC_SIZE);
            }

            // WireGuard §5.4.5: (T_i_send, T_i_recv) = Kdf2(C, empty)
            // Responder sends with T_i_recv and receives with T_i_send.
            transportKeys = Hkdf.kdf2(chainingKey, EMPTY);
            TransportSession session = new TransportSession(
                transportKeys[1], // responder sending key = T_i_recv
                transportKeys[0], // responder receiving key = T_i_send
                localIndex,
                remoteIndex,
                false
            );
            return new ResponseResult(packet, session);
        } finally {
            responderState.zeroize();
            CryptoUtils.zeroize(chainingKey, hash, ephPriv, ephPub, dhEe, dhEs, tau, key, mac1Key);
            if (transportKeys != null) {
                CryptoUtils.zeroize(transportKeys[0], transportKeys[1]);
            }
        }
    }

    /**
     * Consumes a 92-byte Handshake Response (Type 2) packet on the initiator side and derives the
     * initiator {@link TransportSession}. Zeroizes {@code initiatorState} only if consumption succeeds.
     */
    public static TransportSession consumeResponse(
        byte[] packet,
        int offset,
        int length,
        HandshakeState initiatorState,
        byte[] localStaticPrivate,
        byte[] localStaticPublic,
        byte[] presharedKey
    ) throws GeneralSecurityException {
        if (packet == null || offset < 0 || length != WireGuardConstants.HANDSHAKE_RESPONSE_SIZE
            || offset + length > packet.length) {
            throw new GeneralSecurityException("Invalid handshake response size: " + length);
        }
        if (packet[offset] != WireGuardConstants.MSG_HANDSHAKE_RESPONSE
            || packet[offset + 1] != 0 || packet[offset + 2] != 0 || packet[offset + 3] != 0) {
            throw new GeneralSecurityException("Invalid handshake response header");
        }

        int remoteIndex = CryptoUtils.getIntLE(packet, offset + 4);
        int receiverIndex = CryptoUtils.getIntLE(packet, offset + 8);
        if (receiverIndex != initiatorState.localIndex()) {
            throw new GeneralSecurityException("Handshake response receiver index mismatch");
        }

        byte[] mac1Key = Blake2s.hash(WireGuardConstants.LABEL_MAC1, localStaticPublic);
        try {
            byte[] mac1 = Arrays.copyOfRange(packet, offset + 60, offset + 76);
            byte[] expectedMac1 = Blake2s.mac(mac1Key, Arrays.copyOfRange(packet, offset, offset + 60));
            if (!CryptoUtils.constantTimeEquals(mac1, expectedMac1)) {
                throw new GeneralSecurityException("Handshake response MAC1 verification failed");
            }
        } finally {
            CryptoUtils.zeroize(mac1Key);
        }

        byte[] remoteEphPub = Arrays.copyOfRange(packet, offset + 12, offset + 44);
        byte[] encryptedNothing = Arrays.copyOfRange(packet, offset + 44, offset + 60);
        byte[] psk = (presharedKey == null) ? ZERO_PSK : presharedKey;

        byte[] chainingKey = initiatorState.chainingKey().clone();
        byte[] hash = initiatorState.hash().clone();
        byte[] dhEe = null;
        byte[] dhSe = null;
        byte[] tau = null;
        byte[] key = null;
        byte[][] transportKeys = null;

        try {
            chainingKey = kdf1AndZeroPrev(chainingKey, remoteEphPub);
            hash = mixHashAndZeroPrev(hash, remoteEphPub);

            dhEe = X25519.dh(initiatorState.ephemeralPrivate(), remoteEphPub);
            chainingKey = kdf1AndZeroPrev(chainingKey, dhEe);

            dhSe = X25519.dh(localStaticPrivate, remoteEphPub);
            chainingKey = kdf1AndZeroPrev(chainingKey, dhSe);

            byte[][] kdfPsk = Hkdf.kdf3(chainingKey, psk);
            CryptoUtils.zeroize(chainingKey);
            chainingKey = kdfPsk[0];
            tau = kdfPsk[1];
            key = kdfPsk[2];

            hash = mixHashAndZeroPrev(hash, tau);
            byte[] decryptedNothing = ChaCha20Poly1305.decrypt(key, 0L, encryptedNothing, hash);
            if (decryptedNothing.length != 0) {
                throw new GeneralSecurityException("Handshake response encrypted_nothing was non-empty");
            }
            hash = mixHashAndZeroPrev(hash, encryptedNothing);

            transportKeys = Hkdf.kdf2(chainingKey, EMPTY);
            TransportSession session = new TransportSession(
                transportKeys[0], // initiator sending key = T_i_send
                transportKeys[1], // initiator receiving key = T_i_recv
                initiatorState.localIndex(),
                remoteIndex,
                true
            );
            initiatorState.zeroize();
            return session;
        } finally {
            CryptoUtils.zeroize(chainingKey, hash, dhEe, dhSe, tau, key);
            if (transportKeys != null) {
                CryptoUtils.zeroize(transportKeys[0], transportKeys[1]);
            }
        }
    }

    /**
     * Creates a 64-byte Cookie Reply (Type 3) packet using XChaCha20-Poly1305.
     */
    public static byte[] createCookieReply(
        int receiverIndex,
        byte[] peerMac1,
        byte[] localStaticPublic,
        byte[] cookie
    ) throws GeneralSecurityException {
        if (cookie == null || cookie.length != WireGuardConstants.COOKIE_SIZE) {
            throw new IllegalArgumentException("Cookie must be 16 bytes");
        }
        byte[] nonce = new byte[ChaCha20Poly1305.XNONCE_SIZE];
        SECURE_RANDOM.nextBytes(nonce);

        byte[] cookieKey = Blake2s.hash(WireGuardConstants.LABEL_COOKIE, localStaticPublic);
        try {
            byte[] encryptedCookie = ChaCha20Poly1305.xEncrypt(cookieKey, nonce, cookie, peerMac1);
            byte[] packet = new byte[WireGuardConstants.COOKIE_REPLY_SIZE];
            packet[0] = WireGuardConstants.MSG_COOKIE_REPLY;
            CryptoUtils.putIntLE(packet, 4, receiverIndex);
            System.arraycopy(nonce, 0, packet, 8, ChaCha20Poly1305.XNONCE_SIZE);
            System.arraycopy(encryptedCookie, 0, packet, 32, encryptedCookie.length);
            return packet;
        } finally {
            CryptoUtils.zeroize(cookieKey);
        }
    }

    /**
     * Consumes a 64-byte Cookie Reply (Type 3) packet and returns the decrypted 16-byte cookie.
     */
    public static byte[] consumeCookieReply(
        byte[] packet,
        int offset,
        int length,
        int expectedReceiverIndex,
        byte[] lastSentMac1,
        byte[] peerStaticPublic
    ) throws GeneralSecurityException {
        if (packet == null || offset < 0 || length != WireGuardConstants.COOKIE_REPLY_SIZE
            || offset + length > packet.length) {
            throw new GeneralSecurityException("Invalid cookie reply size: " + length);
        }
        if (packet[offset] != WireGuardConstants.MSG_COOKIE_REPLY
            || packet[offset + 1] != 0 || packet[offset + 2] != 0 || packet[offset + 3] != 0) {
            throw new GeneralSecurityException("Invalid cookie reply header");
        }
        int receiverIndex = CryptoUtils.getIntLE(packet, offset + 4);
        if (receiverIndex != expectedReceiverIndex) {
            throw new GeneralSecurityException("Cookie reply receiver index mismatch");
        }

        byte[] nonce = Arrays.copyOfRange(packet, offset + 8, offset + 32);
        byte[] encryptedCookie = Arrays.copyOfRange(packet, offset + 32, offset + 64);
        byte[] cookieKey = Blake2s.hash(WireGuardConstants.LABEL_COOKIE, peerStaticPublic);
        try {
            byte[] cookie = ChaCha20Poly1305.xDecrypt(cookieKey, nonce, encryptedCookie, lastSentMac1);
            if (cookie.length != WireGuardConstants.COOKIE_SIZE) {
                throw new GeneralSecurityException("Decrypted cookie has unexpected length: " + cookie.length);
            }
            return cookie;
        } finally {
            CryptoUtils.zeroize(cookieKey);
        }
    }

    private static byte[] mixHash(byte[] hash, byte[] data) {
        return Blake2s.hash(hash, data);
    }

    private static byte[] mixHashAndZeroPrev(byte[] prevHash, byte[] data) {
        byte[] next = Blake2s.hash(prevHash, data);
        CryptoUtils.zeroize(prevHash);
        return next;
    }

    private static byte[] kdf1AndZeroPrev(byte[] prevKey, byte[] input) {
        byte[] next = Hkdf.kdf1(prevKey, input);
        CryptoUtils.zeroize(prevKey);
        return next;
    }
}
