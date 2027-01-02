package com.github.ike2117.wireguard.config;

import com.github.ike2117.wireguard.config.NetworkSyntax.HostPort;
import com.github.ike2117.wireguard.config.StrictIniParser.Section;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

/**
 * A fully validated configuration of a dial-out WireGuard peer: exactly one interface, at least one peer,
 * loopback-bound client tunnels, and opt-in server tunnels that only reach loopback targets.
 * {@link #render()} is the only source of the text wireproxy reads.
 */
record ClientConfig(Interface iface, List<Peer> peers, List<Tunnel> tunnels, List<ServerTunnel> serverTunnels) {
    private static final int DEFAULT_SERVER_INACTIVITY_TIMEOUT = 60;
    private static final int MAX_SERVER_INACTIVITY_TIMEOUT = 86400;
    /** Shortest {@code AllowedIPs} prefixes accepted next to server tunnels. */
    private static final int MIN_INBOUND_PREFIX_IPV4 = 8;
    private static final int MIN_INBOUND_PREFIX_IPV6 = 32;
    /** TCP ports of SSH, Pterodactyl SFTP, Docker, RCON, and common admin panels and metrics. */
    private static final Set<Integer> ADMIN_PORTS = Set.of(22, 2022, 2375, 2376, 8080, 9090, 25575);

    /** Lists are canonical and comma-separated; optional fields are {@code null} if unset. */
    record Interface(String privateKey, String address, String dns, Integer mtu) {}

    record Peer(String publicKey, String presharedKey, HostPort endpoint, String allowedIps, Integer keepalive) {}

    /** {@code inactivityTimeout} is only ever set on {@code [UDPProxyTunnel]}. */
    record Tunnel(boolean udp, HostPort bindAddress, HostPort target, Integer inactivityTimeout) {}

    /**
     * Opens {@code listenPort} on the WireGuard side and forwards it to a loopback {@code target}.
     * {@code inactivityTimeout} is always set for UDP and never for TCP.
     */
    record ServerTunnel(boolean udp, int listenPort, HostPort target, Integer inactivityTimeout) {
        String section() {
            return sectionOf(udp);
        }

        static String sectionOf(boolean udp) {
            return udp ? "[UDPServerTunnel]" : "[TCPServerTunnel]";
        }
    }

    /**
     * Validates the assembled sections of a whole configuration. {@code env} resolves {@code $VAR}
     * references in {@code PrivateKey} and {@code PublicKey}.
     */
    static ClientConfig from(List<Section> sections, Map<String, String> env) throws ConfigIssueException {
        Interface iface = null;
        List<Peer> peers = new ArrayList<>();
        List<Tunnel> tunnels = new ArrayList<>();
        List<ServerTunnel> serverTunnels = new ArrayList<>();
        for (Section section : sections) {
            Map<String, String> values = section.values();
            switch (section.name()) {
                case StrictIniParser.INTERFACE -> {
                    if (iface != null) {
                        throw new ConfigIssueException("exactly one [Interface] section is allowed");
                    }
                    iface = parseInterface(values, env);
                }
                case StrictIniParser.PEER -> peers.add(parsePeer(values, env));
                case StrictIniParser.TCP_CLIENT_TUNNEL -> tunnels.add(parseTunnel(values, false));
                case StrictIniParser.UDP_PROXY_TUNNEL -> tunnels.add(parseTunnel(values, true));
                case StrictIniParser.TCP_SERVER_TUNNEL -> serverTunnels.add(parseServerTunnel(values, false));
                case StrictIniParser.UDP_SERVER_TUNNEL -> serverTunnels.add(parseServerTunnel(values, true));
                default -> {
                    if (!section.name().isEmpty() || !values.isEmpty()) {
                        throw new ConfigIssueException("configuration contains unresolved top-level directives");
                    }
                }
            }
        }
        if (iface == null) {
            throw new ConfigIssueException("[Interface] section with a PrivateKey is missing");
        }
        if (peers.isEmpty()) {
            throw new ConfigIssueException("[Peer] section with a PublicKey is missing");
        }
        if (!serverTunnels.isEmpty()) {
            validateInboundSources(iface, peers);
            validateServerTunnels(serverTunnels, tunnels);
        }
        return new ClientConfig(iface, List.copyOf(peers), List.copyOf(tunnels), List.copyOf(serverTunnels));
    }

    /** wireproxy has no source filter of its own, so {@code AllowedIPs} decides who can use server tunnels. */
    private static void validateInboundSources(Interface iface, List<Peer> peers) throws ConfigIssueException {
        if (iface.address() == null) {
            throw new ConfigIssueException("[Interface] Address is required by [TCPServerTunnel] and [UDPServerTunnel]");
        }
        for (Peer peer : peers) {
            // wireproxy would read a missing list as "any address".
            if (peer.allowedIps() == null) {
                throw new ConfigIssueException(
                    "[Peer] AllowedIPs is required by [TCPServerTunnel] and [UDPServerTunnel]; "
                        + "set it to the address of the remote proxy, such as 10.10.0.1/32"
                );
            }
            for (String network : peer.allowedIps().split(", ")) {
                if (prefixLength(network) < (isIpv6(network) ? MIN_INBOUND_PREFIX_IPV6 : MIN_INBOUND_PREFIX_IPV4)) {
                    throw new ConfigIssueException(
                        "[Peer] AllowedIPs is too broad for [TCPServerTunnel] and [UDPServerTunnel] (shortest prefix: /"
                            + MIN_INBOUND_PREFIX_IPV4 + " for IPv4, /" + MIN_INBOUND_PREFIX_IPV6 + " for IPv6)"
                    );
                }
            }
        }
    }

    private static void validateServerTunnels(List<ServerTunnel> serverTunnels, List<Tunnel> tunnels)
        throws ConfigIssueException {
        Set<Integer> tcpPorts = new HashSet<>();
        Set<Integer> udpPorts = new HashSet<>();
        for (ServerTunnel server : serverTunnels) {
            // wireproxy exits if it cannot open a port. TCP and UDP ports are independent.
            if (!(server.udp() ? udpPorts : tcpPorts).add(server.listenPort())) {
                throw new ConfigIssueException(server.section() + " ListenPort is used by more than one section");
            }
            // Otherwise remote peers could reach the client tunnel's target with the identity of this host.
            for (Tunnel client : tunnels) {
                if (client.udp() == server.udp() && client.bindAddress().equals(server.target())) {
                    throw new ConfigIssueException(
                        server.section() + " Target must not be the BindAddress of a client tunnel"
                    );
                }
            }
        }
    }

    /** What the operator should know about the ports opened to the WireGuard side. Never contains keys. */
    List<String> warnings() {
        if (serverTunnels.isEmpty()) {
            return List.of();
        }
        List<String> warnings = new ArrayList<>();
        warnings.add("Inbound ports open to the addresses in [Peer] AllowedIPs: " + serverTunnels.stream()
            .map(server -> (server.udp() ? "UDP " : "TCP ") + server.listenPort() + " -> " + server.target())
            .collect(Collectors.joining(", ")));
        for (ServerTunnel server : serverTunnels) {
            if (!server.udp() && ADMIN_PORTS.contains(server.target().port())) {
                warnings.add(server.section() + " Target uses port " + server.target().port()
                    + ", which is common for administration; make sure that remote peers should reach it");
            }
        }
        for (Peer peer : peers) {
            for (String network : peer.allowedIps().split(", ")) {
                if (prefixLength(network) < (isIpv6(network) ? 128 : 32)) {
                    warnings.add("[Peer] AllowedIPs contains " + network + "; every address in it can use the inbound "
                        + "ports. Prefer the single address of the remote proxy");
                }
            }
        }
        return List.copyOf(warnings);
    }

    /** Whether this needs a wireproxy with {@code [UDPServerTunnel]}, which others silently ignore. */
    boolean usesUdpServerTunnel() {
        return serverTunnels.stream().anyMatch(ServerTunnel::udp);
    }

    private static boolean isIpv6(String network) {
        return network.indexOf(':') >= 0;
    }

    private static int prefixLength(String network) {
        return Integer.parseInt(network.substring(network.indexOf('/') + 1));
    }

    /** Canonical wireproxy configuration, generated only from validated fields. */
    String render() {
        StringBuilder out = new StringBuilder();
        out.append("[Interface]\n");
        append(out, "PrivateKey", iface.privateKey());
        append(out, "Address", iface.address());
        append(out, "DNS", iface.dns());
        append(out, "MTU", iface.mtu());
        for (Peer peer : peers) {
            out.append("\n[Peer]\n");
            append(out, "PublicKey", peer.publicKey());
            append(out, "PresharedKey", peer.presharedKey());
            append(out, "Endpoint", peer.endpoint());
            append(out, "AllowedIPs", peer.allowedIps());
            append(out, "PersistentKeepalive", peer.keepalive());
        }
        for (Tunnel tunnel : tunnels) {
            out.append(tunnel.udp() ? "\n[UDPProxyTunnel]\n" : "\n[TCPClientTunnel]\n");
            append(out, "BindAddress", tunnel.bindAddress());
            append(out, "Target", tunnel.target());
            append(out, "InactivityTimeout", tunnel.inactivityTimeout());
        }
        for (ServerTunnel server : serverTunnels) {
            out.append('\n').append(server.section()).append('\n');
            append(out, "ListenPort", server.listenPort());
            append(out, "Target", server.target());
            append(out, "InactivityTimeout", server.inactivityTimeout());
        }
        return out.toString();
    }

    /** Key material that must not appear in logs. */
    Set<String> secrets() {
        Set<String> secrets = new LinkedHashSet<>();
        secrets.add(iface.privateKey());
        for (Peer peer : peers) {
            secrets.add(peer.publicKey());
            if (peer.presharedKey() != null) {
                secrets.add(peer.presharedKey());
            }
        }
        return Set.copyOf(secrets);
    }

    /** Omits key material, unlike the default record representation. */
    @Override
    public String toString() {
        return "ClientConfig[peers=" + peers.size() + ", tunnels=" + tunnels.size()
            + ", serverTunnels=" + serverTunnels.size() + "]";
    }

    private static void append(StringBuilder out, String name, Object value) {
        if (value != null) {
            out.append(name).append(" = ").append(value).append('\n');
        }
    }

    /** The validated {@code PrivateKey} of an {@code [Interface]} section. */
    static String privateKey(Map<String, String> values, Map<String, String> env) throws ConfigIssueException {
        return key("[Interface] PrivateKey", expand("[Interface] PrivateKey", values.get("privatekey"), env));
    }

    private static Interface parseInterface(Map<String, String> values, Map<String, String> env)
        throws ConfigIssueException {
        return new Interface(
            privateKey(values, env),
            list("[Interface] Address", values.get("address"), "IP addresses with an optional /prefix",
                item -> item.indexOf('/') < 0 ? NetworkSyntax.ip(item) : NetworkSyntax.cidr(item)),
            list("[Interface] DNS", values.get("dns"), "IP addresses", NetworkSyntax::ip),
            integer("[Interface] MTU", values.get("mtu"), 576, 65535)
        );
    }

    private static Peer parsePeer(Map<String, String> values, Map<String, String> env) throws ConfigIssueException {
        String psk = values.get("presharedkey");
        return new Peer(
            key("[Peer] PublicKey", expand("[Peer] PublicKey", values.get("publickey"), env)),
            psk == null ? null : key("[Peer] PresharedKey", psk),
            endpoint(values.get("endpoint")),
            list("[Peer] AllowedIPs", values.get("allowedips"), "networks in address/prefix form", NetworkSyntax::cidr),
            integer("[Peer] PersistentKeepalive", values.get("persistentkeepalive"), 0, 65535)
        );
    }

    private static Tunnel parseTunnel(Map<String, String> values, boolean udp) throws ConfigIssueException {
        String label = udp ? "[UDPProxyTunnel]" : "[TCPClientTunnel]";
        HostPort bind = numericHostPort(label + " BindAddress", values.get("bindaddress"));
        if (!bind.isLoopback()) {
            throw new ConfigIssueException(
                label + " BindAddress must bind to a numeric loopback address (127.0.0.0/8 or [::1])"
            );
        }
        return new Tunnel(
            udp,
            bind,
            numericHostPort(label + " Target", values.get("target")),
            integer(label + " InactivityTimeout", values.get("inactivitytimeout"), 0, Integer.MAX_VALUE)
        );
    }

    private static ServerTunnel parseServerTunnel(Map<String, String> values, boolean udp) throws ConfigIssueException {
        String label = ServerTunnel.sectionOf(udp);
        Integer listenPort = integer(label + " ListenPort", values.get("listenport"), 1, 65535);
        if (listenPort == null) {
            throw new ConfigIssueException(label + " ListenPort is required");
        }
        HostPort target = numericHostPort(label + " Target", values.get("target"));
        // Remote peers must not reach the LAN, other containers or cloud metadata through this host.
        if (!target.isLoopback()) {
            throw new ConfigIssueException(label + " Target must be a numeric loopback address (127.0.0.0/8 or [::1])");
        }
        Integer timeout = null;
        if (udp) {
            timeout = integer(
                label + " InactivityTimeout", values.get("inactivitytimeout"), 1, MAX_SERVER_INACTIVITY_TIMEOUT
            );
            if (timeout == null) {
                timeout = DEFAULT_SERVER_INACTIVITY_TIMEOUT;
            }
        }
        return new ServerTunnel(udp, listenPort, target, timeout);
    }

    /** wireproxy expands these references itself, but the snapshot must only contain validated values. */
    private static String expand(String name, String value, Map<String, String> env) throws ConfigIssueException {
        if (value == null || !value.startsWith("$")) {
            return value;
        }
        String resolved = env.get(value.substring(1));
        if (resolved == null) {
            throw new ConfigIssueException(name + " references an unset environment variable");
        }
        return resolved;
    }

    private static String key(String name, String value) throws ConfigIssueException {
        if (isPlaceholderOrBlank(value)) {
            throw new ConfigIssueException(name + " is missing or still set to a placeholder value");
        }
        if (!isKey(value)) {
            throw new ConfigIssueException(
                name + " is not a valid WireGuard key (expected 32 bytes encoded as base64)"
            );
        }
        return value;
    }

    static boolean isKey(String value) {
        try {
            return value != null && value.length() == 44 && Base64.getDecoder().decode(value).length == 32;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static HostPort endpoint(String value) throws ConfigIssueException {
        if (value == null || value.isBlank()) {
            throw new ConfigIssueException("[Peer] Endpoint is required (this host always dials out)");
        }
        if (isPlaceholderEndpoint(value)) {
            throw new ConfigIssueException("[Peer] Endpoint is still set to an example placeholder");
        }
        HostPort parsed = NetworkSyntax.hostPort(value, true);
        if (parsed == null) {
            throw new ConfigIssueException(
                "[Peer] Endpoint must be a literal hostname:port, IPv4:port or [IPv6]:port with port 1-65535"
            );
        }
        return parsed;
    }

    private static HostPort numericHostPort(String name, String value) throws ConfigIssueException {
        HostPort parsed = value == null ? null : NetworkSyntax.hostPort(value, false);
        if (parsed == null) {
            throw new ConfigIssueException(
                name + " must be a numeric IPv4:port or [IPv6]:port with port 1-65535"
                    + (name.endsWith("BindAddress") ? " on a loopback address (127.0.0.0/8 or [::1])" : "")
            );
        }
        return parsed;
    }

    private static String list(String name, String value, String expected, UnaryOperator<String> canonicalize)
        throws ConfigIssueException {
        if (value == null) {
            return null;
        }
        List<String> items = new ArrayList<>();
        for (String item : value.split(",", -1)) {
            String canonical = canonicalize.apply(item.strip());
            if (canonical == null) {
                throw new ConfigIssueException(name + " must be a comma-separated list of literal " + expected);
            }
            items.add(canonical);
        }
        return String.join(", ", items);
    }

    private static Integer integer(String name, String value, int min, int max) throws ConfigIssueException {
        if (value == null) {
            return null;
        }
        Integer number = NetworkSyntax.decimal(value, min, max);
        if (number == null) {
            throw new ConfigIssueException(name + " must be an integer between " + min + " and " + max);
        }
        return number;
    }

    private static boolean isPlaceholderOrBlank(String value) {
        if (value == null || value.isBlank()) {
            return true;
        }
        String upper = value.toUpperCase(Locale.ROOT);
        return upper.contains("REPLACE_WITH")
            || upper.contains("YOUR_")
            || upper.contains("PLACEHOLDER")
            || upper.contains("CHANGEME")
            || (value.startsWith("<") && value.endsWith(">"));
    }

    private static boolean isPlaceholderEndpoint(String endpoint) {
        int port = endpoint.lastIndexOf(':');
        String host = (port < 0 ? endpoint : endpoint.substring(0, port)).toLowerCase(Locale.ROOT);
        for (String domain : new String[] { "example.com", "example.org", "example.net" }) {
            if (host.equals(domain) || host.endsWith("." + domain)) {
                return true;
            }
        }
        return isPlaceholderOrBlank(endpoint);
    }
}
