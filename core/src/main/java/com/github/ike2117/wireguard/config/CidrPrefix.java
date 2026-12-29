package com.github.ike2117.wireguard.config;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Validated IPv4 or IPv6 CIDR prefix (e.g., {@code 10.0.0.2/32}, {@code 10.0.0.0/24}, {@code fd00::/64}).
 */
public final class CidrPrefix {
    private final InetAddress address;
    private final byte[] networkBytes;
    private final int prefixLength;

    private CidrPrefix(InetAddress address, byte[] networkBytes, int prefixLength) {
        this.address = address;
        this.networkBytes = networkBytes;
        this.prefixLength = prefixLength;
    }

    public static CidrPrefix parse(String cidr) {
        Objects.requireNonNull(cidr, "cidr");
        String trimmed = cidr.trim();
        int slash = trimmed.indexOf('/');
        if (slash <= 0 || slash == trimmed.length() - 1 || trimmed.indexOf('/', slash + 1) >= 0) {
            throw new IllegalArgumentException("Invalid CIDR notation: " + cidr);
        }

        String ipPart = trimmed.substring(0, slash).trim();
        String prefixPart = trimmed.substring(slash + 1).trim();

        InetAddress addr = parseLiteralAddress(ipPart);
        int maxBits = (addr instanceof Inet4Address) ? 32 : 128;
        int prefix;
        try {
            prefix = Integer.parseInt(prefixPart);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid CIDR prefix length in: " + cidr, e);
        }
        if (prefix < 0 || prefix > maxBits) {
            throw new IllegalArgumentException(
                "CIDR prefix length must be between 0 and " + maxBits + ", got: " + prefix
            );
        }

        byte[] masked = mask(addr.getAddress(), prefix);
        return new CidrPrefix(addr, masked, prefix);
    }

    private static InetAddress parseLiteralAddress(String literal) {
        // Reject hostnames so parsing never triggers DNS lookups.
        if (literal.isEmpty()) {
            throw new IllegalArgumentException("Empty IP address in CIDR");
        }
        boolean looksV4 = literal.indexOf('.') >= 0 && literal.indexOf(':') < 0;
        boolean looksV6 = literal.indexOf(':') >= 0;
        if (!looksV4 && !looksV6) {
            throw new IllegalArgumentException("Not a valid IP literal: " + literal);
        }
        if (looksV4) {
            for (int i = 0; i < literal.length(); i++) {
                char c = literal.charAt(i);
                if ((c < '0' || c > '9') && c != '.') {
                    throw new IllegalArgumentException("Invalid IPv4 literal: " + literal);
                }
            }
        } else {
            for (int i = 0; i < literal.length(); i++) {
                char c = literal.charAt(i);
                boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
                if (!hex && c != ':' && c != '.') {
                    throw new IllegalArgumentException("Invalid IPv6 literal: " + literal);
                }
            }
        }
        try {
            return InetAddress.getByName(literal);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Invalid IP literal: " + literal, e);
        }
    }

    private static byte[] mask(byte[] raw, int prefixLength) {
        byte[] out = new byte[raw.length];
        int fullBytes = prefixLength / 8;
        int remBits = prefixLength % 8;
        System.arraycopy(raw, 0, out, 0, fullBytes);
        if (remBits > 0 && fullBytes < raw.length) {
            int maskByte = (0xFF << (8 - remBits)) & 0xFF;
            out[fullBytes] = (byte) (raw[fullBytes] & maskByte);
        }
        return out;
    }

    public InetAddress address() {
        return address;
    }

    public int prefixLength() {
        return prefixLength;
    }

    public boolean isIpv4() {
        return address instanceof Inet4Address;
    }

    public boolean isIpv6() {
        return address instanceof Inet6Address;
    }

    /**
     * Returns {@code true} if {@code candidate} falls within this CIDR subnet.
     */
    public boolean contains(InetAddress candidate) {
        Objects.requireNonNull(candidate, "candidate");
        byte[] candidateBytes = candidate.getAddress();
        if (candidateBytes.length != networkBytes.length) {
            return false;
        }
        byte[] masked = mask(candidateBytes, prefixLength);
        return Arrays.equals(networkBytes, masked);
    }

    public String canonicalNetwork() {
        try {
            return InetAddress.getByAddress(networkBytes).getHostAddress() + "/" + prefixLength;
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return address.getHostAddress() + "/" + prefixLength;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof CidrPrefix other)) {
            return false;
        }
        return prefixLength == other.prefixLength
            && Objects.equals(address, other.address);
    }

    @Override
    public int hashCode() {
        return Objects.hash(address, prefixLength);
    }
}
