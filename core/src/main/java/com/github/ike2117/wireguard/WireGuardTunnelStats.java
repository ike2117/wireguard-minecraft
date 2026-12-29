package com.github.ike2117.wireguard;

/**
 * Immutable telemetry snapshot for a {@link WireGuardClient} instance.
 */
public record WireGuardTunnelStats(
    WireGuardTunnelState state,
    int localUdpPort,
    String peerEndpoint,
    long handshakesCompleted,
    long lastHandshakeEpochMillis,
    long packetsSent,
    long packetsReceived,
    long bytesSent,
    long bytesReceived
) {}
