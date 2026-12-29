package com.github.ike2117.wireguard.config;

import com.github.ike2117.wireguard.config.NetworkSyntax.HostPort;
import com.github.ike2117.wireguard.config.StrictIniParser.Section;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * A fully validated client-only configuration: exactly one interface, at least one peer, and only
 * loopback-bound client tunnels. {@link #render()} is the only source of the text wireproxy reads.
 */
record ClientConfig(Interface iface, List<Peer> peers, List<Tunnel> tunnels) {
    /** Lists are canonical and comma-separated; optional fields are {@code null} if unset. */
    record Interface(String privateKey, String address, String dns, Integer mtu) {}

    record Peer(String publicKey, String presharedKey, HostPort endpoint, String allowedIps, Integer keepalive) {}

    /** {@code inactivityTimeout} is only ever set on {@code [UDPProxyTunnel]}. */
    record Tunnel(boolean udp, HostPort bindAddress, HostPort target, Integer inactivityTimeout) {}

    /**
     * Validates the assembled sections of a whole configuration. {@code env} resolves {@code $VAR}
     * references in {@code PrivateKey} and {@code PublicKey}.
     */
    static ClientConfig from(List<Section> sections, Map<String, String> env) throws ConfigIssueException {
        Interface iface = null;
        List<Peer> peers = new ArrayList<>();
        List<Tunnel> tunnels = new ArrayList<>();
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
        return new ClientConfig(iface, List.copyOf(peers), List.copyOf(tunnels));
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
        return "ClientConfig[peers=" + peers.size() + ", tunnels=" + tunnels.size() + "]";
    }

    private static void append(StringBuilder out, String name, Object value) {
        if (value != null) {
            out.append(name).append(" = ").append(value).append('\n');
        }
    }

    private static Interface parseInterface(Map<String, String> values, Map<String, String> env)
        throws ConfigIssueException {
        return new Interface(
            key("[Interface] PrivateKey", expand("[Interface] PrivateKey", values.get("privatekey"), env)),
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
        try {
            if (value.length() == 44 && Base64.getDecoder().decode(value).length == 32) {
                return value;
            }
        } catch (IllegalArgumentException ignored) {
            // Reported below without echoing the value.
        }
        throw new ConfigIssueException(name + " is not a valid WireGuard key (expected 32 bytes encoded as base64)");
    }

    private static HostPort endpoint(String value) throws ConfigIssueException {
        if (value == null || value.isBlank()) {
            throw new ConfigIssueException("[Peer] Endpoint is required in client-only mode");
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
