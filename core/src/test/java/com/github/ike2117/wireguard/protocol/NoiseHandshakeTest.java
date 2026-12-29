package com.github.ike2117.wireguard.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.github.ike2117.wireguard.crypto.X25519;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import org.junit.jupiter.api.Test;

class NoiseHandshakeTest {
    @Test
    void fullHandshakeAndTransportWithPresharedKey() throws Exception {
        byte[] initiatorPriv = X25519.generatePrivateKey();
        byte[] initiatorPub = X25519.publicKey(initiatorPriv);
        byte[] responderPriv = X25519.generatePrivateKey();
        byte[] responderPub = X25519.publicKey(responderPriv);
        byte[] psk = X25519.generatePrivateKey();

        runRoundTrip(initiatorPriv, initiatorPub, responderPriv, responderPub, psk);
    }

    @Test
    void fullHandshakeAndTransportWithoutPresharedKey() throws Exception {
        byte[] initiatorPriv = X25519.generatePrivateKey();
        byte[] initiatorPub = X25519.publicKey(initiatorPriv);
        byte[] responderPriv = X25519.generatePrivateKey();
        byte[] responderPub = X25519.publicKey(responderPriv);

        runRoundTrip(initiatorPriv, initiatorPub, responderPriv, responderPub, null);
    }

    private void runRoundTrip(
        byte[] initiatorPriv,
        byte[] initiatorPub,
        byte[] responderPriv,
        byte[] responderPub,
        byte[] psk
    ) throws Exception {
        NoiseHandshake.InitiationResult init = NoiseHandshake.createInitiation(
            initiatorPriv, initiatorPub, responderPub, 0x11223344, null
        );
        assertEquals(WireGuardConstants.HANDSHAKE_INITIATION_SIZE, init.packet().length);

        // Tampered MAC1 must fail
        byte[] badMac = init.packet().clone();
        badMac[120] ^= 0xFF;
        assertThrows(
            GeneralSecurityException.class,
            () -> NoiseHandshake.consumeInitiation(
                badMac, 0, badMac.length, responderPriv, responderPub, initiatorPub, null
            )
        );

        NoiseHandshake.ConsumedInitiation consumed = NoiseHandshake.consumeInitiation(
            init.packet(), 0, init.packet().length, responderPriv, responderPub, initiatorPub, null
        );
        assertArrayEquals(initiatorPub, consumed.remoteStaticPublic());

        // Replaying the same initiation packet must fail TAI64N monotonicity check
        assertThrows(
            GeneralSecurityException.class,
            () -> NoiseHandshake.consumeInitiation(
                init.packet(), 0, init.packet().length, responderPriv, responderPub, initiatorPub, consumed.timestamp()
            )
        );

        NoiseHandshake.ResponseResult resp = NoiseHandshake.createResponse(
            consumed.state(), initiatorPub, psk, 0x55667788, null
        );
        assertEquals(WireGuardConstants.HANDSHAKE_RESPONSE_SIZE, resp.packet().length);

        TransportSession initiatorSession = NoiseHandshake.consumeResponse(
            resp.packet(), 0, resp.packet().length, init.state(), initiatorPriv, initiatorPub, psk
        );
        TransportSession responderSession = resp.session();

        // Initiator -> Responder: empty keepalive
        byte[] keepalive = initiatorSession.encryptTransport(new byte[0]);
        assertEquals(WireGuardConstants.TRANSPORT_MIN_SIZE, keepalive.length);
        assertEquals(0, responderSession.decryptTransport(keepalive, 0, keepalive.length).length);

        // Replay of keepalive must fail
        assertThrows(
            GeneralSecurityException.class,
            () -> responderSession.decryptTransport(keepalive, 0, keepalive.length)
        );

        // Synthetic IPv4 packet (23 bytes -> padded to 32 bytes, then trimmed back to 23 bytes!)
        byte[] ipv4Payload = new byte[23];
        ipv4Payload[0] = 0x45; // IPv4, IHL=5
        ipv4Payload[2] = 0x00;
        ipv4Payload[3] = 23; // total length = 23
        ipv4Payload[20] = 'M';
        ipv4Payload[21] = 'C';
        ipv4Payload[22] = '!';

        byte[] encIpv4 = initiatorSession.encryptTransport(ipv4Payload);
        // Header (16) + padded payload (32) + tag (16) = 64 bytes
        assertEquals(64, encIpv4.length);
        assertArrayEquals(ipv4Payload, responderSession.decryptTransport(encIpv4, 0, encIpv4.length));

        // Responder -> Initiator transport packet
        byte[] replyPayload = "mesh-packet-1234".getBytes(StandardCharsets.US_ASCII); // 16 bytes exact
        byte[] encReply = responderSession.encryptTransport(replyPayload);
        assertArrayEquals(replyPayload, initiatorSession.decryptTransport(encReply, 0, encReply.length));

        initiatorSession.zeroize();
        responderSession.zeroize();
    }

    @Test
    void cookieReplyRoundTrip() throws Exception {
        byte[] responderPriv = X25519.generatePrivateKey();
        byte[] responderPub = X25519.publicKey(responderPriv);
        byte[] initiatorPriv = X25519.generatePrivateKey();
        byte[] initiatorPub = X25519.publicKey(initiatorPriv);

        NoiseHandshake.InitiationResult init = NoiseHandshake.createInitiation(
            initiatorPriv, initiatorPub, responderPub, 0x01020304, null
        );
        byte[] cookie = new byte[16];
        for (int i = 0; i < 16; i++) {
            cookie[i] = (byte) (i + 10);
        }

        byte[] cookieReply = NoiseHandshake.createCookieReply(
            init.state().localIndex(), init.state().lastMac1(), responderPub, cookie
        );
        assertEquals(WireGuardConstants.COOKIE_REPLY_SIZE, cookieReply.length);

        byte[] decryptedCookie = NoiseHandshake.consumeCookieReply(
            cookieReply, 0, cookieReply.length, init.state().localIndex(), init.state().lastMac1(), responderPub
        );
        assertArrayEquals(cookie, decryptedCookie);
        init.state().zeroize();
    }
}
