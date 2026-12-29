package com.github.ike2117.wireguard.config;

import java.net.InetSocketAddress;
import java.util.Objects;

/**
 * Parsed WireGuard peer endpoint supporting {@code host:port}, {@code ipv4:port}, and {@code [ipv6]:port}.
 */
public record EndpointAddress(String host, int port) {
    public EndpointAddress {
        Objects.requireNonNull(host, "host");
        host = host.trim();
        if (host.isEmpty()) {
            throw new IllegalArgumentException("Endpoint host cannot be blank");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Endpoint port must be between 1 and 65535, got: " + port);
        }
    }

    public static EndpointAddress parse(String endpoint) {
        Objects.requireNonNull(endpoint, "endpoint");
        String trimmed = endpoint.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Endpoint cannot be blank");
        }

        String host;
        String portStr;
        if (trimmed.startsWith("[")) {
            int closeBracket = trimmed.indexOf(']');
            if (closeBracket <= 1 || closeBracket + 2 > trimmed.length() || trimmed.charAt(closeBracket + 1) != ':') {
                throw new IllegalArgumentException("Invalid bracketed IPv6 endpoint: " + endpoint);
            }
            host = trimmed.substring(1, closeBracket);
            portStr = trimmed.substring(closeBracket + 2);
        } else {
            int colon = trimmed.lastIndexOf(':');
            if (colon <= 0 || colon == trimmed.length() - 1) {
                throw new IllegalArgumentException("Endpoint must be in host:port format: " + endpoint);
            }
            if (trimmed.indexOf(':') != colon) {
                throw new IllegalArgumentException("IPv6 endpoints must be bracketed as [addr]:port: " + endpoint);
            }
            host = trimmed.substring(0, colon);
            portStr = trimmed.substring(colon + 1);
        }

        int port;
        try {
            port = Integer.parseInt(portStr.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid port in endpoint: " + endpoint, e);
        }
        return new EndpointAddress(host, port);
    }

    public InetSocketAddress toSocketAddress() {
        return new InetSocketAddress(host, port);
    }

    @Override
    public String toString() {
        if (host.indexOf(':') >= 0) {
            return "[" + host + "]:" + port;
        }
        return host + ":" + port;
    }
}
