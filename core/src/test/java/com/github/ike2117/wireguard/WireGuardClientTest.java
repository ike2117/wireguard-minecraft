package com.github.ike2117.wireguard;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.config.WireGuardConfig;
import com.github.ike2117.wireguard.config.WireGuardKey;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class WireGuardClientTest {
    private static WireGuardPlatform testPlatform(String name) {
        return new WireGuardPlatform() {
            @Override
            public String platformName() {
                return name;
            }

            @Override
            public Path configDirectory() {
                return Path.of(".");
            }

            @Override
            public WireGuardLogger logger() {
                return new WireGuardLogger() {
                    @Override
                    public void info(String message) {}

                    @Override
                    public void warn(String message) {}

                    @Override
                    public void error(String message, Throwable throwable) {}
                };
            }
        };
    }

    @Test
    void startAndStopTransitionsState() {
        WireGuardKey clientPriv = WireGuardKey.generatePrivateKey();
        WireGuardKey peerPub = WireGuardKey.generatePrivateKey().derivePublicKey();

        WireGuardConfig config = new WireGuardConfig(
            clientPriv.toBase64(),
            List.of("10.0.0.2/32"),
            WireGuardConfig.DEFAULT_MTU,
            new WireGuardConfig.PeerConfig(
                peerPub.toBase64(),
                null,
                "127.0.0.1:51999",
                List.of("10.0.0.0/24"),
                WireGuardConfig.DEFAULT_PERSISTENT_KEEPALIVE_SECONDS
            )
        );

        try (WireGuardClient client = new WireGuardClient(testPlatform("lifecycle"))) {
            assertEquals(WireGuardTunnelState.STOPPED, client.state());
            client.start(config);
            assertEquals(WireGuardTunnelState.HANDSHAKING, client.state());
            assertTrue(client.localPort() > 0);
            assertThrows(IllegalStateException.class, () -> client.start(config));
            client.stop();
            assertEquals(WireGuardTunnelState.STOPPED, client.state());
        }
    }

    @Test
    void fullLoopbackUdpHandshakeAndBidirectionalEncryptedExchange() throws Exception {
        WireGuardKey responderPriv = WireGuardKey.generatePrivateKey();
        WireGuardKey responderPub = responderPriv.derivePublicKey();
        WireGuardKey initiatorPriv = WireGuardKey.generatePrivateKey();
        WireGuardKey initiatorPub = initiatorPriv.derivePublicKey();
        WireGuardKey psk = WireGuardKey.generatePrivateKey();

        BlockingQueue<byte[]> responderInbox = new LinkedBlockingQueue<>();
        BlockingQueue<byte[]> initiatorInbox = new LinkedBlockingQueue<>();

        WireGuardConfig responderConfig = new WireGuardConfig(
            responderPriv.toBase64(),
            List.of("10.66.66.1/32"),
            WireGuardConfig.DEFAULT_MTU,
            0, // ephemeral UDP port
            new WireGuardConfig.PeerConfig(
                initiatorPub.toBase64(),
                psk.toBase64(),
                null, // passive responder learns initiator endpoint on handshake
                List.of("10.66.66.2/32"),
                0
            ),
            WireGuardConfig.MinecraftOptions.DEFAULT
        );

        try (
            WireGuardClient responder = new WireGuardClient(testPlatform("responder"));
            WireGuardClient initiator = new WireGuardClient(testPlatform("initiator"))
        ) {
            responder.setPacketHandler(responderInbox::add);
            initiator.setPacketHandler(initiatorInbox::add);

            responder.start(responderConfig);
            int responderPort = responder.localPort();
            assertTrue(responderPort > 0);

            WireGuardConfig initiatorConfig = new WireGuardConfig(
                initiatorPriv.toBase64(),
                List.of("10.66.66.2/32"),
                WireGuardConfig.DEFAULT_MTU,
                0,
                new WireGuardConfig.PeerConfig(
                    responderPub.toBase64(),
                    psk.toBase64(),
                    "127.0.0.1:" + responderPort,
                    List.of("10.66.66.0/24"),
                    25
                ),
                WireGuardConfig.MinecraftOptions.DEFAULT
            );
            initiator.start(initiatorConfig);

            // Wait for both sides to reach CONNECTED over real UDP loopback
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline
                && (initiator.state() != WireGuardTunnelState.CONNECTED
                    || responder.state() != WireGuardTunnelState.CONNECTED)) {
                Thread.sleep(20);
            }
            assertEquals(WireGuardTunnelState.CONNECTED, initiator.state(), "Initiator should connect");
            assertEquals(WireGuardTunnelState.CONNECTED, responder.state(), "Responder should connect");

            // Send synthetic IPv4 packet initiator -> responder
            byte[] ipv4Ping = new byte[28];
            ipv4Ping[0] = 0x45;
            ipv4Ping[2] = 0x00;
            ipv4Ping[3] = 28;
            byte[] tag = "MC-PING!".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(tag, 0, ipv4Ping, 20, tag.length);

            assertTrue(initiator.sendPacket(ipv4Ping));
            byte[] receivedAtResponder = responderInbox.poll(3, TimeUnit.SECONDS);
            assertNotNull(receivedAtResponder, "Responder should receive encrypted packet over UDP");
            assertArrayEquals(ipv4Ping, receivedAtResponder);

            // Send synthetic IPv4 packet responder -> initiator
            byte[] ipv4Pong = new byte[28];
            ipv4Pong[0] = 0x45;
            ipv4Pong[2] = 0x00;
            ipv4Pong[3] = 28;
            byte[] replyTag = "MC-PONG!".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(replyTag, 0, ipv4Pong, 20, replyTag.length);

            assertTrue(responder.sendPacket(ipv4Pong));
            byte[] receivedAtInitiator = initiatorInbox.poll(3, TimeUnit.SECONDS);
            assertNotNull(receivedAtInitiator, "Initiator should receive encrypted reply over UDP");
            assertArrayEquals(ipv4Pong, receivedAtInitiator);

            WireGuardTunnelStats iStats = initiator.stats();
            assertEquals(1L, iStats.handshakesCompleted());
            assertTrue(iStats.packetsSent() >= 2); // confirmation keepalive + ping
            assertTrue(iStats.packetsReceived() >= 1);
            assertTrue(iStats.lastHandshakeEpochMillis() > 0);
        }
    }
}
