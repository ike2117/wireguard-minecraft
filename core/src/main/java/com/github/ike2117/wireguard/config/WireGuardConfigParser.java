package com.github.ike2117.wireguard.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Parser and serializer for standard WireGuard {@code .conf} INI files with optional
 * {@code [Minecraft]} extension settings.
 */
public final class WireGuardConfigParser {
    private WireGuardConfigParser() {}

    public static WireGuardConfig parse(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        return parse(Files.readString(file, StandardCharsets.UTF_8));
    }

    public static WireGuardConfig parse(String content) {
        Objects.requireNonNull(content, "content");

        String section = null;
        boolean seenInterface = false;
        boolean seenPeer = false;

        String privateKey = null;
        List<String> interfaceAddresses = new ArrayList<>();
        int mtu = WireGuardConfig.DEFAULT_MTU;
        int listenPort = WireGuardConfig.DEFAULT_LISTEN_PORT;

        String peerPublicKey = null;
        String peerPresharedKey = null;
        String peerEndpoint = null;
        List<String> peerAllowedIps = new ArrayList<>();
        int persistentKeepalive = 0;

        boolean autoStart = true;
        List<WireGuardConfig.ForwardRule> forwardRules = new ArrayList<>();

        String[] lines = content.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            int lineNum = i + 1;
            String line = stripComments(lines[i]).trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length() - 1).trim().toLowerCase(Locale.ROOT);
                switch (section) {
                    case "interface" -> {
                        if (seenInterface) {
                            throw new IllegalArgumentException("Duplicate [Interface] section at line " + lineNum);
                        }
                        seenInterface = true;
                    }
                    case "peer" -> {
                        if (seenPeer) {
                            throw new IllegalArgumentException(
                                "Multiple [Peer] sections are not yet supported (line " + lineNum + ")"
                            );
                        }
                        seenPeer = true;
                    }
                    case "minecraft" -> {
                        // Optional extension section
                    }
                    default -> throw new IllegalArgumentException(
                        "Unknown section '[" + section + "]' at line " + lineNum
                    );
                }
                continue;
            }

            if (section == null) {
                throw new IllegalArgumentException("Key-value pair outside any section at line " + lineNum);
            }

            int eq = line.indexOf('=');
            if (eq <= 0) {
                throw new IllegalArgumentException("Expected 'Key = Value' at line " + lineNum + ": " + line);
            }
            String key = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(eq + 1).trim();

            switch (section) {
                case "interface" -> {
                    switch (key) {
                        case "privatekey" -> privateKey = validateKey(value, "PrivateKey", lineNum);
                        case "address" -> addCidrs(value, interfaceAddresses, lineNum);
                        case "mtu" -> mtu = parseInt(value, "MTU", lineNum);
                        case "listenport" -> listenPort = parseInt(value, "ListenPort", lineNum);
                        case "dns", "table", "preup", "postup", "predown", "postdown", "saveconfig" -> {
                            // Standard wg-quick fields ignored cleanly in userspace mode.
                        }
                        default -> throw new IllegalArgumentException(
                            "Unknown [Interface] option '" + key + "' at line " + lineNum
                        );
                    }
                }
                case "peer" -> {
                    switch (key) {
                        case "publickey" -> peerPublicKey = validateKey(value, "PublicKey", lineNum);
                        case "presharedkey" -> peerPresharedKey = validateKey(value, "PresharedKey", lineNum);
                        case "endpoint" -> {
                            EndpointAddress parsed = EndpointAddress.parse(value);
                            peerEndpoint = parsed.toString();
                        }
                        case "allowedips" -> addCidrs(value, peerAllowedIps, lineNum);
                        case "persistentkeepalive" ->
                            persistentKeepalive = parseInt(value, "PersistentKeepalive", lineNum);
                        default -> throw new IllegalArgumentException(
                            "Unknown [Peer] option '" + key + "' at line " + lineNum
                        );
                    }
                }
                case "minecraft" -> {
                    switch (key) {
                        case "autostart" -> autoStart = parseBoolean(value, "AutoStart", lineNum);
                        case "forward" -> forwardRules.add(WireGuardConfig.ForwardRule.parse(value));
                        default -> throw new IllegalArgumentException(
                            "Unknown [Minecraft] option '" + key + "' at line " + lineNum
                        );
                    }
                }
                default -> throw new IllegalStateException("Unexpected section: " + section);
            }
        }

        if (!seenInterface) {
            throw new IllegalArgumentException("Missing required [Interface] section");
        }
        if (!seenPeer) {
            throw new IllegalArgumentException("Missing required [Peer] section");
        }
        if (privateKey == null) {
            throw new IllegalArgumentException("Missing required PrivateKey in [Interface]");
        }
        if (peerPublicKey == null) {
            throw new IllegalArgumentException("Missing required PublicKey in [Peer]");
        }

        return new WireGuardConfig(
            privateKey,
            interfaceAddresses,
            mtu,
            listenPort,
            new WireGuardConfig.PeerConfig(
                peerPublicKey,
                peerPresharedKey,
                peerEndpoint,
                peerAllowedIps,
                persistentKeepalive
            ),
            new WireGuardConfig.MinecraftOptions(autoStart, forwardRules)
        );
    }

    /**
     * Serializes a {@link WireGuardConfig} to standard WireGuard {@code .conf} syntax.
     */
    public static String serialize(WireGuardConfig config) {
        Objects.requireNonNull(config, "config");
        StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n");
        sb.append("PrivateKey = ").append(config.privateKeyBase64()).append('\n');
        if (!config.interfaceAddresses().isEmpty()) {
            sb.append("Address = ").append(String.join(", ", config.interfaceAddresses())).append('\n');
        }
        if (config.listenPort() > 0) {
            sb.append("ListenPort = ").append(config.listenPort()).append('\n');
        }
        if (config.mtu() != WireGuardConfig.DEFAULT_MTU) {
            sb.append("MTU = ").append(config.mtu()).append('\n');
        }

        WireGuardConfig.PeerConfig peer = config.peer();
        sb.append("\n[Peer]\n");
        sb.append("PublicKey = ").append(peer.publicKeyBase64()).append('\n');
        if (peer.presharedKeyBase64() != null) {
            sb.append("PresharedKey = ").append(peer.presharedKeyBase64()).append('\n');
        }
        if (peer.endpoint() != null) {
            sb.append("Endpoint = ").append(peer.endpoint()).append('\n');
        }
        if (!peer.allowedIps().isEmpty()) {
            sb.append("AllowedIPs = ").append(String.join(", ", peer.allowedIps())).append('\n');
        }
        if (peer.persistentKeepaliveSeconds() > 0) {
            sb.append("PersistentKeepalive = ").append(peer.persistentKeepaliveSeconds()).append('\n');
        }

        WireGuardConfig.MinecraftOptions mc = config.minecraft();
        if (mc != null && (!mc.autoStart() || !mc.forwardRules().isEmpty())) {
            sb.append("\n[Minecraft]\n");
            sb.append("AutoStart = ").append(mc.autoStart()).append('\n');
            for (WireGuardConfig.ForwardRule rule : mc.forwardRules()) {
                sb.append("Forward = ").append(rule).append('\n');
            }
        }
        return sb.toString();
    }

    /**
     * Produces a documented example {@code wireguard.conf.example} file with a freshly generated keypair comment.
     */
    public static String generateExampleTemplate() {
        WireGuardKey privateKey = WireGuardKey.generatePrivateKey();
        WireGuardKey publicKey = privateKey.derivePublicKey();
        try {
            return """
                # WireGuard Minecraft configuration example.
                # Rename this file to 'wireguard.conf' and fill in your peer settings.
                # NEVER commit real private keys or preshared keys to version control!
                #
                # Generated public key for the PrivateKey below (add this to your WireGuard server):
                #   %s

                [Interface]
                PrivateKey = %s
                Address = 10.66.66.2/32
                MTU = 1420

                [Peer]
                PublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY_BASE64
                # PresharedKey = OPTIONAL_PRESHARED_KEY_BASE64
                Endpoint = wg.example.com:51820
                AllowedIPs = 10.66.66.0/24
                PersistentKeepalive = 25

                [Minecraft]
                AutoStart = true
                # Forward = 25565 -> 10.66.66.1:25565
                """.formatted(publicKey.toBase64(), privateKey.toBase64());
        } finally {
            privateKey.zeroize();
            publicKey.zeroize();
        }
    }

    private static String stripComments(String line) {
        int hash = line.indexOf('#');
        int semi = line.indexOf(';');
        int cut = -1;
        if (hash >= 0 && semi >= 0) {
            cut = Math.min(hash, semi);
        } else if (hash >= 0) {
            cut = hash;
        } else if (semi >= 0) {
            cut = semi;
        }
        return cut >= 0 ? line.substring(0, cut) : line;
    }

    private static String validateKey(String value, String name, int lineNum) {
        try {
            WireGuardKey key = WireGuardKey.fromBase64(value);
            String canonical = key.toBase64();
            key.zeroize();
            return canonical;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                "Invalid " + name + " at line " + lineNum + ": " + e.getMessage(),
                e
            );
        }
    }

    private static void addCidrs(String value, List<String> dest, int lineNum) {
        for (String part : value.split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            try {
                CidrPrefix parsed = CidrPrefix.parse(trimmed);
                dest.add(parsed.toString());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid CIDR at line " + lineNum + ": " + trimmed, e);
            }
        }
    }

    private static int parseInt(String value, String name, int lineNum) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + name + " at line " + lineNum + ": " + value);
        }
    }

    private static boolean parseBoolean(String value, String name, int lineNum) {
        String lower = value.toLowerCase(Locale.ROOT);
        if ("true".equals(lower) || "1".equals(lower) || "yes".equals(lower)) {
            return true;
        }
        if ("false".equals(lower) || "0".equals(lower) || "no".equals(lower)) {
            return false;
        }
        throw new IllegalArgumentException("Invalid boolean for " + name + " at line " + lineNum + ": " + value);
    }
}
