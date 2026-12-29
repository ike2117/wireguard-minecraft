package com.github.ike2117.wireguard;

import com.github.ike2117.wireguard.config.EndpointAddress;
import com.github.ike2117.wireguard.config.WireGuardConfig;
import com.github.ike2117.wireguard.config.WireGuardKey;
import com.github.ike2117.wireguard.crypto.CryptoUtils;
import com.github.ike2117.wireguard.crypto.Tai64n;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import com.github.ike2117.wireguard.protocol.HandshakeState;
import com.github.ike2117.wireguard.protocol.NoiseHandshake;
import com.github.ike2117.wireguard.protocol.TransportSession;
import com.github.ike2117.wireguard.protocol.WireGuardConstants;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Userspace WireGuard client engine running over standard UDP sockets ({@link DatagramChannel})
 * on dedicated daemon threads (zero root/TUN requirement, strictly off Minecraft main/region threads).
 */
public final class WireGuardClient implements AutoCloseable {
    private static final int MAX_UDP_PACKET_SIZE = 65535;
    private static final byte[] EMPTY_PAYLOAD = new byte[0];

    private final WireGuardPlatform platform;
    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicReference<WireGuardTunnelState> state =
        new AtomicReference<>(WireGuardTunnelState.STOPPED);
    private final AtomicReference<Consumer<byte[]>> packetHandler = new AtomicReference<>();

    private final Object cryptoLock = new Object();

    // Key material (zeroized on stop)
    private byte[] localStaticPrivate;
    private byte[] localStaticPublic;
    private byte[] peerStaticPublic;
    private byte[] presharedKey;
    private byte[] lastPeerTimestamp;

    // Cookie cache (valid for 120s per WireGuard spec)
    private byte[] cachedCookie;
    private long cachedCookieNanos;

    // Handshake & transport sessions
    private HandshakeState activeInitiation;
    private TransportSession currentSession;
    private TransportSession previousSession;
    private TransportSession pendingResponderSession;

    // Network & scheduling state
    private volatile WireGuardConfig activeConfig;
    private volatile DatagramChannel channel;
    private volatile InetSocketAddress peerSocketAddress;
    private volatile int boundLocalPort = -1;
    private Thread receiverThread;
    private ScheduledExecutorService scheduler;

    // Timers & metrics
    private final AtomicLong handshakesCompleted = new AtomicLong();
    private final AtomicLong lastHandshakeEpochMillis = new AtomicLong();
    private final AtomicLong lastSentNanos = new AtomicLong();
    private final AtomicLong lastHandshakeAttemptNanos = new AtomicLong();
    private final AtomicLong packetsSent = new AtomicLong();
    private final AtomicLong packetsReceived = new AtomicLong();
    private final AtomicLong bytesSent = new AtomicLong();
    private final AtomicLong bytesReceived = new AtomicLong();

    public WireGuardClient(WireGuardPlatform platform) {
        this.platform = Objects.requireNonNull(platform, "platform");
    }

    public WireGuardTunnelState state() {
        return state.get();
    }

    public WireGuardPlatform platform() {
        return platform;
    }

    public int localPort() {
        return boundLocalPort;
    }

    /**
     * Registers a callback invoked on the WireGuard receiver daemon thread for each decrypted non-empty payload.
     */
    public void setPacketHandler(Consumer<byte[]> handler) {
        this.packetHandler.set(handler);
    }

    public WireGuardTunnelStats stats() {
        InetSocketAddress peerAddr = peerSocketAddress;
        String endpointStr = peerAddr != null
            ? peerAddr.getHostString() + ":" + peerAddr.getPort()
            : (activeConfig != null && activeConfig.peer().endpoint() != null
                ? activeConfig.peer().endpoint()
                : "none");
        return new WireGuardTunnelStats(
            state.get(),
            boundLocalPort,
            endpointStr,
            handshakesCompleted.get(),
            lastHandshakeEpochMillis.get(),
            packetsSent.get(),
            packetsReceived.get(),
            bytesSent.get(),
            bytesReceived.get()
        );
    }

    public synchronized void start(WireGuardConfig config) {
        Objects.requireNonNull(config, "config");
        WireGuardTunnelState current = state.get();
        if (current != WireGuardTunnelState.STOPPED && current != WireGuardTunnelState.FAILED) {
            throw new IllegalStateException("Cannot start WireGuard client from state: " + current);
        }
        state.set(WireGuardTunnelState.STARTING);

        try {
            loadKeys(config);
            EndpointAddress endpoint = config.peer().parsedEndpoint();
            this.peerSocketAddress = (endpoint == null) ? null : endpoint.toSocketAddress();
            this.activeConfig = config;

            DatagramChannel udp = DatagramChannel.open();
            udp.configureBlocking(true);
            udp.bind(new InetSocketAddress(config.listenPort()));
            this.channel = udp;
            this.boundLocalPort = ((InetSocketAddress) udp.getLocalAddress()).getPort();

            resetCounters();
            state.set(WireGuardTunnelState.HANDSHAKING);

            platform.logger().info(
                "Started WireGuard userspace client on platform '" + platform.platformName()
                    + "' (localPort=" + boundLocalPort
                    + ", endpoint=" + (config.peer().endpoint() != null ? config.peer().endpoint() : "passive")
                    + ", mtu=" + config.mtu() + ")"
            );

            startWorkerThreads(config);

            if (this.peerSocketAddress != null) {
                initiateHandshakeInternal();
            }
        } catch (Exception e) {
            platform.logger().error("Failed to start WireGuard client", e);
            cleanupResources();
            state.set(WireGuardTunnelState.FAILED);
            if (e instanceof IllegalArgumentException iae) {
                throw iae;
            }
            throw new IllegalStateException("Failed to start WireGuard client: " + e.getMessage(), e);
        }
    }

    /**
     * Encrypts and sends a payload over the active WireGuard transport session.
     *
     * @return {@code true} if the packet was encrypted and sent; {@code false} if no active session exists yet.
     */
    public boolean sendPacket(byte[] payload) throws IOException {
        Objects.requireNonNull(payload, "payload");
        TransportSession session;
        synchronized (cryptoLock) {
            session = currentSession;
        }
        if (session == null || session.isExpired()) {
            return false;
        }
        InetSocketAddress target = this.peerSocketAddress;
        DatagramChannel udp = this.channel;
        if (target == null || udp == null || !udp.isOpen()) {
            return false;
        }

        try {
            byte[] encrypted = session.encryptTransport(payload);
            sendDatagram(udp, encrypted, target);
            lastSentNanos.set(System.nanoTime());
            packetsSent.incrementAndGet();
            bytesSent.addAndGet(payload.length);
            return true;
        } catch (GeneralSecurityException e) {
            platform.logger().warn("Transport encryption failed; triggering rekey: " + e.getMessage());
            triggerRekeyIfNeeded();
            return false;
        }
    }

    /**
     * Sends an empty WireGuard keepalive packet (Type 4 with 0-byte inner payload) if connected.
     */
    public boolean sendKeepalive() throws IOException {
        return sendPacket(EMPTY_PAYLOAD);
    }

    /**
     * Forces an immediate handshake initiation if a peer endpoint is configured.
     */
    public void initiateHandshakeNow() {
        if (state.get() == WireGuardTunnelState.STOPPED || state.get() == WireGuardTunnelState.STOPPING) {
            return;
        }
        initiateHandshakeInternal();
    }

    public synchronized void stop() {
        WireGuardTunnelState current = state.get();
        if (current == WireGuardTunnelState.STOPPED) {
            return;
        }
        state.set(WireGuardTunnelState.STOPPING);
        platform.logger().info("Stopping WireGuard client on platform '" + platform.platformName() + "'");
        cleanupResources();
        state.set(WireGuardTunnelState.STOPPED);
    }

    @Override
    public void close() {
        stop();
    }

    private void loadKeys(WireGuardConfig config) {
        WireGuardKey priv = config.privateKey();
        WireGuardKey pub = priv.derivePublicKey();
        WireGuardKey peerPub = config.peer().publicKey();
        WireGuardKey psk = config.peer().presharedKey();

        synchronized (cryptoLock) {
            this.localStaticPrivate = priv.toBytes();
            this.localStaticPublic = pub.toBytes();
            this.peerStaticPublic = peerPub.toBytes();
            this.presharedKey = (psk == null) ? null : psk.toBytes();
            this.lastPeerTimestamp = null;
            this.cachedCookie = null;
            this.cachedCookieNanos = 0L;
        }

        priv.zeroize();
        pub.zeroize();
        peerPub.zeroize();
        if (psk != null) {
            psk.zeroize();
        }
    }

    private void resetCounters() {
        handshakesCompleted.set(0);
        lastHandshakeEpochMillis.set(0);
        lastSentNanos.set(0);
        lastHandshakeAttemptNanos.set(0);
        packetsSent.set(0);
        packetsReceived.set(0);
        bytesSent.set(0);
        bytesReceived.set(0);
    }

    private void startWorkerThreads(WireGuardConfig config) {
        this.receiverThread = new Thread(this::receiveLoop, "wireguard-udp-rx-" + platform.platformName());
        this.receiverThread.setDaemon(true);
        this.receiverThread.start();

        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "wireguard-timer-" + platform.platformName());
            t.setDaemon(true);
            return t;
        });
        this.scheduler.scheduleAtFixedRate(
            () -> runMaintenanceTick(config),
            1,
            1,
            TimeUnit.SECONDS
        );
    }

    private void receiveLoop() {
        ByteBuffer buffer = ByteBuffer.allocate(MAX_UDP_PACKET_SIZE);
        DatagramChannel udp = this.channel;
        while (udp != null && udp.isOpen() && isActiveState()) {
            try {
                buffer.clear();
                SocketAddress sender = udp.receive(buffer);
                if (sender == null) {
                    continue;
                }
                buffer.flip();
                int len = buffer.remaining();
                if (len < 4) {
                    continue;
                }
                byte[] packet = new byte[len];
                buffer.get(packet);
                handleIncomingPacket(packet, sender);
            } catch (ClosedChannelException e) {
                break;
            } catch (IOException e) {
                if (isActiveState()) {
                    platform.logger().warn("UDP receive error: " + e.getMessage());
                }
            } catch (Exception e) {
                if (isActiveState()) {
                    platform.logger().error("Unexpected error in WireGuard receiver loop", e);
                }
            }
        }
    }

    private void handleIncomingPacket(byte[] packet, SocketAddress sender) {
        byte type = packet[0];
        if (packet[1] != 0 || packet[2] != 0 || packet[3] != 0) {
            return;
        }
        switch (type) {
            case WireGuardConstants.MSG_HANDSHAKE_INITIATION -> handleHandshakeInitiation(packet, sender);
            case WireGuardConstants.MSG_HANDSHAKE_RESPONSE -> handleHandshakeResponse(packet, sender);
            case WireGuardConstants.MSG_COOKIE_REPLY -> handleCookieReply(packet);
            case WireGuardConstants.MSG_TRANSPORT_DATA -> handleTransportData(packet, sender);
            default -> {
                // Ignore unknown packet types silently per WireGuard spec.
            }
        }
    }

    private void handleHandshakeInitiation(byte[] packet, SocketAddress sender) {
        if (packet.length != WireGuardConstants.HANDSHAKE_INITIATION_SIZE) {
            return;
        }
        byte[] responsePacket;
        synchronized (cryptoLock) {
            if (localStaticPrivate == null || localStaticPublic == null || peerStaticPublic == null) {
                return;
            }
            try {
                NoiseHandshake.ConsumedInitiation consumed = NoiseHandshake.consumeInitiation(
                    packet,
                    0,
                    packet.length,
                    localStaticPrivate,
                    localStaticPublic,
                    peerStaticPublic,
                    lastPeerTimestamp
                );
                if (lastPeerTimestamp == null || Tai64n.isAfter(consumed.timestamp(), lastPeerTimestamp)) {
                    lastPeerTimestamp = consumed.timestamp();
                }

                int localIndex = nextLocalIndex();
                byte[] cookie = currentValidCookie();
                NoiseHandshake.ResponseResult result = NoiseHandshake.createResponse(
                    consumed.state(),
                    consumed.remoteStaticPublic(),
                    presharedKey,
                    localIndex,
                    cookie
                );

                if (pendingResponderSession != null) {
                    pendingResponderSession.zeroize();
                }
                pendingResponderSession = result.session();
                responsePacket = result.packet();
            } catch (GeneralSecurityException e) {
                platform.logger().warn("Rejected incoming handshake initiation: " + e.getMessage());
                return;
            }
        }

        if (sender instanceof InetSocketAddress inetSender) {
            this.peerSocketAddress = inetSender;
        }
        DatagramChannel udp = this.channel;
        if (udp != null && udp.isOpen() && sender != null) {
            try {
                sendDatagram(udp, responsePacket, sender);
                lastSentNanos.set(System.nanoTime());
            } catch (IOException e) {
                platform.logger().warn("Failed to send handshake response: " + e.getMessage());
            }
        }
    }

    private void handleHandshakeResponse(byte[] packet, SocketAddress sender) {
        if (packet.length != WireGuardConstants.HANDSHAKE_RESPONSE_SIZE) {
            return;
        }
        TransportSession newSession;
        synchronized (cryptoLock) {
            if (activeInitiation == null || localStaticPrivate == null || localStaticPublic == null) {
                return;
            }
            try {
                newSession = NoiseHandshake.consumeResponse(
                    packet,
                    0,
                    packet.length,
                    activeInitiation,
                    localStaticPrivate,
                    localStaticPublic,
                    presharedKey
                );
                activeInitiation = null;
                promoteSessionLocked(newSession);
            } catch (GeneralSecurityException e) {
                platform.logger().warn("Rejected incoming handshake response: " + e.getMessage());
                return;
            }
        }

        if (sender instanceof InetSocketAddress inetSender) {
            this.peerSocketAddress = inetSender;
        }
        handshakesCompleted.incrementAndGet();
        lastHandshakeEpochMillis.set(System.currentTimeMillis());
        state.set(WireGuardTunnelState.CONNECTED);

        platform.logger().info(
            "WireGuard handshake completed (localIndex=" + Integer.toHexString(newSession.localIndex())
                + ", remoteIndex=" + Integer.toHexString(newSession.remoteIndex()) + ")"
        );

        // WireGuard §5.4.5: initiator sends empty transport keepalive to confirm session to responder.
        try {
            sendKeepalive();
        } catch (IOException e) {
            platform.logger().warn("Failed to send post-handshake confirmation keepalive: " + e.getMessage());
        }
    }

    private void handleCookieReply(byte[] packet) {
        if (packet.length != WireGuardConstants.COOKIE_REPLY_SIZE) {
            return;
        }
        synchronized (cryptoLock) {
            if (activeInitiation == null || peerStaticPublic == null) {
                return;
            }
            byte[] lastMac1 = activeInitiation.lastMac1();
            if (lastMac1 == null) {
                return;
            }
            try {
                byte[] cookie = NoiseHandshake.consumeCookieReply(
                    packet,
                    0,
                    packet.length,
                    activeInitiation.localIndex(),
                    lastMac1,
                    peerStaticPublic
                );
                if (cachedCookie != null) {
                    CryptoUtils.zeroize(cachedCookie);
                }
                cachedCookie = cookie;
                cachedCookieNanos = System.nanoTime();
            } catch (GeneralSecurityException e) {
                platform.logger().warn("Rejected cookie reply: " + e.getMessage());
            } finally {
                CryptoUtils.zeroize(lastMac1);
            }
        }
    }

    private void handleTransportData(byte[] packet, SocketAddress sender) {
        if (packet.length < WireGuardConstants.TRANSPORT_MIN_SIZE) {
            return;
        }
        int receiverIndex = CryptoUtils.getIntLE(packet, 4);
        TransportSession matched;
        boolean wasPendingResponder = false;
        synchronized (cryptoLock) {
            if (currentSession != null && currentSession.localIndex() == receiverIndex) {
                matched = currentSession;
            } else if (pendingResponderSession != null && pendingResponderSession.localIndex() == receiverIndex) {
                matched = pendingResponderSession;
                wasPendingResponder = true;
            } else if (previousSession != null && previousSession.localIndex() == receiverIndex) {
                matched = previousSession;
            } else {
                return;
            }
        }

        byte[] payload;
        try {
            payload = matched.decryptTransport(packet, 0, packet.length);
        } catch (GeneralSecurityException e) {
            return;
        }

        if (sender instanceof InetSocketAddress inetSender) {
            this.peerSocketAddress = inetSender;
        }

        if (wasPendingResponder) {
            synchronized (cryptoLock) {
                if (pendingResponderSession == matched) {
                    pendingResponderSession = null;
                    promoteSessionLocked(matched);
                }
            }
            handshakesCompleted.incrementAndGet();
            lastHandshakeEpochMillis.set(System.currentTimeMillis());
            state.set(WireGuardTunnelState.CONNECTED);
            platform.logger().info(
                "WireGuard responder session confirmed (localIndex=" + Integer.toHexString(matched.localIndex()) + ")"
            );
        }

        packetsReceived.incrementAndGet();
        bytesReceived.addAndGet(payload.length);

        if (payload.length > 0) {
            Consumer<byte[]> handler = packetHandler.get();
            if (handler != null) {
                handler.accept(payload);
            }
        }
    }

    private void runMaintenanceTick(WireGuardConfig config) {
        if (!isActiveState()) {
            return;
        }
        try {
            long now = System.nanoTime();
            boolean shouldInitiate = false;
            boolean shouldSendKeepalive = false;

            synchronized (cryptoLock) {
                if (previousSession != null && previousSession.isExpired()) {
                    previousSession.zeroize();
                    previousSession = null;
                }
                if (currentSession != null && currentSession.isExpired()) {
                    currentSession.zeroize();
                    currentSession = null;
                    if (state.get() == WireGuardTunnelState.CONNECTED) {
                        state.set(WireGuardTunnelState.HANDSHAKING);
                    }
                }

                if (currentSession == null) {
                    long sinceAttemptSec = TimeUnit.NANOSECONDS.toSeconds(now - lastHandshakeAttemptNanos.get());
                    if (peerSocketAddress != null && sinceAttemptSec >= WireGuardConstants.REKEY_TIMEOUT_SECONDS) {
                        shouldInitiate = true;
                    }
                } else {
                    if (currentSession.needsRekey()) {
                        long sinceAttemptSec = TimeUnit.NANOSECONDS.toSeconds(now - lastHandshakeAttemptNanos.get());
                        if (peerSocketAddress != null && sinceAttemptSec >= WireGuardConstants.REKEY_TIMEOUT_SECONDS) {
                            shouldInitiate = true;
                        }
                    }
                    int keepaliveSec = config.peer().persistentKeepaliveSeconds();
                    if (keepaliveSec > 0) {
                        long sinceSentSec = TimeUnit.NANOSECONDS.toSeconds(now - lastSentNanos.get());
                        if (sinceSentSec >= keepaliveSec) {
                            shouldSendKeepalive = true;
                        }
                    }
                }
            }

            if (shouldInitiate) {
                initiateHandshakeInternal();
            } else if (shouldSendKeepalive) {
                sendKeepalive();
            }
        } catch (Exception e) {
            if (isActiveState()) {
                platform.logger().warn("WireGuard maintenance tick error: " + e.getMessage());
            }
        }
    }

    private void initiateHandshakeInternal() {
        InetSocketAddress target = this.peerSocketAddress;
        DatagramChannel udp = this.channel;
        if (target == null || udp == null || !udp.isOpen()) {
            return;
        }

        byte[] initiationPacket;
        synchronized (cryptoLock) {
            if (localStaticPrivate == null || localStaticPublic == null || peerStaticPublic == null) {
                return;
            }
            try {
                if (activeInitiation != null) {
                    activeInitiation.zeroize();
                    activeInitiation = null;
                }
                int localIndex = nextLocalIndex();
                byte[] cookie = currentValidCookie();
                NoiseHandshake.InitiationResult result = NoiseHandshake.createInitiation(
                    localStaticPrivate,
                    localStaticPublic,
                    peerStaticPublic,
                    localIndex,
                    cookie
                );
                activeInitiation = result.state();
                initiationPacket = result.packet();
                lastHandshakeAttemptNanos.set(System.nanoTime());
            } catch (GeneralSecurityException e) {
                platform.logger().error("Failed to build WireGuard handshake initiation", e);
                return;
            }
        }

        try {
            sendDatagram(udp, initiationPacket, target);
            lastSentNanos.set(System.nanoTime());
        } catch (IOException e) {
            platform.logger().warn("Failed to send WireGuard handshake initiation: " + e.getMessage());
        }
    }

    private void triggerRekeyIfNeeded() {
        if (peerSocketAddress != null) {
            initiateHandshakeInternal();
        }
    }

    private void promoteSessionLocked(TransportSession newSession) {
        if (previousSession != null) {
            previousSession.zeroize();
        }
        previousSession = currentSession;
        currentSession = newSession;
    }

    private byte[] currentValidCookie() {
        if (cachedCookie == null) {
            return null;
        }
        long ageSec = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - cachedCookieNanos);
        if (ageSec >= WireGuardConstants.COOKIE_LIFETIME_SECONDS) {
            CryptoUtils.zeroize(cachedCookie);
            cachedCookie = null;
            return null;
        }
        return cachedCookie;
    }

    private int nextLocalIndex() {
        int idx;
        do {
            idx = secureRandom.nextInt();
        } while (idx == 0);
        return idx;
    }

    private void sendDatagram(DatagramChannel udp, byte[] data, SocketAddress target) throws IOException {
        udp.send(ByteBuffer.wrap(data), target);
    }

    private boolean isActiveState() {
        WireGuardTunnelState s = state.get();
        return s == WireGuardTunnelState.HANDSHAKING || s == WireGuardTunnelState.CONNECTED;
    }

    private void cleanupResources() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            try {
                scheduler.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            scheduler = null;
        }

        DatagramChannel udp = this.channel;
        this.channel = null;
        if (udp != null) {
            try {
                udp.close();
            } catch (IOException ignored) {
                // Closing during shutdown
            }
        }

        if (receiverThread != null) {
            receiverThread.interrupt();
            try {
                receiverThread.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            receiverThread = null;
        }

        synchronized (cryptoLock) {
            if (activeInitiation != null) {
                activeInitiation.zeroize();
                activeInitiation = null;
            }
            if (currentSession != null) {
                currentSession.zeroize();
                currentSession = null;
            }
            if (previousSession != null) {
                previousSession.zeroize();
                previousSession = null;
            }
            if (pendingResponderSession != null) {
                pendingResponderSession.zeroize();
                pendingResponderSession = null;
            }
            CryptoUtils.zeroize(
                localStaticPrivate,
                localStaticPublic,
                peerStaticPublic,
                presharedKey,
                lastPeerTimestamp,
                cachedCookie
            );
            localStaticPrivate = null;
            localStaticPublic = null;
            peerStaticPublic = null;
            presharedKey = null;
            lastPeerTimestamp = null;
            cachedCookie = null;
        }

        boundLocalPort = -1;
        peerSocketAddress = null;
        activeConfig = null;
    }
}
