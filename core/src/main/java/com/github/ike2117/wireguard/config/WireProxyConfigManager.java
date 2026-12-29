package com.github.ike2117.wireguard.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Manages {@code wireproxy.conf} generation, raw passthrough, environment variable overrides
 * (for Docker/Pterodactyl deployments), and placeholder validation.
 *
 * <p>Secret values ({@code PrivateKey}, {@code PresharedKey}) are never logged or included in error messages.
 */
public final class WireProxyConfigManager {
    public static final String CONFIG_FILE_NAME = "wireproxy.conf";
    public static final String RUNTIME_CONFIG_FILE_NAME = ".wireproxy-runtime.conf";

    public static final String ENV_PRIVATE_KEY = "WG_PRIVATE_KEY";
    public static final String ENV_PEER_PUBLIC_KEY = "WG_PEER_PUBLIC_KEY";
    public static final String ENV_PRESHARED_KEY = "WG_PRESHARED_KEY";
    public static final String ENV_ENDPOINT = "WG_ENDPOINT";
    public static final String ENV_ADDRESS = "WG_ADDRESS";
    public static final String ENV_BIND_ADDRESS = "WG_BIND_ADDRESS";
    public static final String ENV_TARGET = "WG_TARGET";
    public static final String ENV_MTU = "WG_MTU";
    public static final String ENV_KEEPALIVE = "WG_KEEPALIVE";

    private static final Set<PosixFilePermission> OWNER_READ_WRITE =
        PosixFilePermissions.fromString("rw-------");

    private static final Set<String> TUNNEL_SECTIONS = Set.of(
        "tcpservertunnel",
        "udpservertunnel",
        "tcpclienttunnel",
        "udpclienttunnel"
    );

    public record ResolutionResult(
        boolean configured,
        Path effectiveConfigPath,
        boolean temporaryRuntimeFile,
        boolean createdDefaultFile,
        String unconfiguredReason
    ) {
        public static ResolutionResult configured(
            Path effectiveConfigPath,
            boolean temporaryRuntimeFile,
            boolean createdDefaultFile
        ) {
            return new ResolutionResult(true, effectiveConfigPath, temporaryRuntimeFile, createdDefaultFile, null);
        }

        public static ResolutionResult unconfigured(
            Path configPath,
            boolean createdDefaultFile,
            String reason
        ) {
            return new ResolutionResult(false, configPath, false, createdDefaultFile, reason);
        }
    }

    private final Map<String, String> env;

    public WireProxyConfigManager() {
        this(System.getenv());
    }

    public WireProxyConfigManager(Map<String, String> env) {
        this.env = Objects.requireNonNull(env, "env");
    }

    /**
     * Generates a default {@code wireproxy.conf} if missing, applies any {@code WG_*} environment overrides
     * while preserving all raw {@code wireproxy} sections/options, and checks for placeholder credentials.
     */
    public ResolutionResult prepareConfig(Path configDir) throws IOException {
        Objects.requireNonNull(configDir, "configDir");
        Files.createDirectories(configDir);

        Path configFile = configDir.resolve(CONFIG_FILE_NAME);
        boolean createdDefault = false;
        if (!Files.exists(configFile)) {
            Files.writeString(configFile, defaultTemplate(), StandardCharsets.UTF_8);
            applyRestrictivePermissions(configFile);
            createdDefault = true;
        }

        String rawContent = Files.readString(configFile, StandardCharsets.UTF_8);
        Map<String, String> activeEnv = collectActiveOverrides();
        String resolvedContent = activeEnv.isEmpty()
            ? rawContent
            : applyEnvOverrides(rawContent, activeEnv);

        String placeholderIssue = detectPlaceholderIssue(resolvedContent);
        if (placeholderIssue != null) {
            cleanupRuntimeConfig(configDir);
            return ResolutionResult.unconfigured(configFile, createdDefault, placeholderIssue);
        }

        if (activeEnv.isEmpty()) {
            cleanupRuntimeConfig(configDir);
            return ResolutionResult.configured(configFile, false, createdDefault);
        }

        Path runtimeFile = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        Files.writeString(runtimeFile, resolvedContent, StandardCharsets.UTF_8);
        applyRestrictivePermissions(runtimeFile);
        return ResolutionResult.configured(runtimeFile, true, createdDefault);
    }

    public static void cleanupRuntimeConfig(Path configDir) {
        if (configDir == null) {
            return;
        }
        try {
            Files.deleteIfExists(configDir.resolve(RUNTIME_CONFIG_FILE_NAME));
        } catch (IOException ignored) {
            // Best-effort cleanup
        }
    }

    public static String defaultTemplate() {
        return """
            # WireGuard Minecraft (wireproxy) configuration
            # Any valid wireproxy section/option is passed through untouched.
            # Container/Pterodactyl deployments may override values via environment variables:
            #   WG_PRIVATE_KEY, WG_PEER_PUBLIC_KEY, WG_PRESHARED_KEY, WG_ENDPOINT,
            #   WG_ADDRESS, WG_MTU, WG_KEEPALIVE, WG_BIND_ADDRESS, WG_TARGET
            #
            # NEVER commit real private keys or preshared keys to version control!

            [Interface]
            PrivateKey = REPLACE_WITH_YOUR_PRIVATE_KEY
            Address = 10.66.66.2/32
            # MTU = 1420

            [Peer]
            PublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY
            # PresharedKey = OPTIONAL_PRESHARED_KEY
            Endpoint = wg.example.com:51820
            AllowedIPs = 10.66.66.0/24
            PersistentKeepalive = 25

            # Expose the local Minecraft server (127.0.0.1:25565) over the WireGuard mesh/proxy IP:
            [TCPServerTunnel]
            BindAddress = 10.66.66.2:25565
            Target = 127.0.0.1:25565

            # Optional: RCON (TCP 25575)
            # [TCPServerTunnel]
            # BindAddress = 10.66.66.2:25575
            # Target = 127.0.0.1:25575

            # Optional: Minecraft Query (UDP 25565)
            # [UDPServerTunnel]
            # BindAddress = 10.66.66.2:25565
            # Target = 127.0.0.1:25565

            # Optional: Simple Voice Chat (UDP 24454)
            # [UDPServerTunnel]
            # BindAddress = 10.66.66.2:24454
            # Target = 127.0.0.1:24454

            # Optional: Outbound tunnel to a remote mesh peer / proxy service
            # [TCPClientTunnel]
            # BindAddress = 127.0.0.1:25566
            # Target = 10.66.66.1:25565
            """;
    }

    private Map<String, String> collectActiveOverrides() {
        Map<String, String> active = new LinkedHashMap<>();
        putIfPresent(active, ENV_PRIVATE_KEY);
        putIfPresent(active, ENV_ADDRESS);
        putIfPresent(active, ENV_MTU);
        putIfPresent(active, ENV_PEER_PUBLIC_KEY);
        putIfPresent(active, ENV_PRESHARED_KEY);
        putIfPresent(active, ENV_ENDPOINT);
        putIfPresent(active, ENV_KEEPALIVE);
        putIfPresent(active, ENV_BIND_ADDRESS);
        putIfPresent(active, ENV_TARGET);
        return active;
    }

    private void putIfPresent(Map<String, String> map, String key) {
        String value = env.get(key);
        if (value != null && !value.isBlank()) {
            map.put(key, value.trim());
        }
    }

    /**
     * Applies environment variable overrides into the raw {@code wireproxy.conf} text while preserving
     * all unrelated sections, comments, and arbitrary {@code wireproxy} directives.
     */
    static String applyEnvOverrides(String rawContent, Map<String, String> overrides) {
        Map<String, String> interfaceOverrides = new LinkedHashMap<>();
        copyIfPresent(overrides, ENV_PRIVATE_KEY, interfaceOverrides, "PrivateKey");
        copyIfPresent(overrides, ENV_ADDRESS, interfaceOverrides, "Address");
        copyIfPresent(overrides, ENV_MTU, interfaceOverrides, "MTU");

        Map<String, String> peerOverrides = new LinkedHashMap<>();
        copyIfPresent(overrides, ENV_PEER_PUBLIC_KEY, peerOverrides, "PublicKey");
        copyIfPresent(overrides, ENV_PRESHARED_KEY, peerOverrides, "PresharedKey");
        copyIfPresent(overrides, ENV_ENDPOINT, peerOverrides, "Endpoint");
        copyIfPresent(overrides, ENV_KEEPALIVE, peerOverrides, "PersistentKeepalive");

        Map<String, String> tunnelOverrides = new LinkedHashMap<>();
        copyIfPresent(overrides, ENV_BIND_ADDRESS, tunnelOverrides, "BindAddress");
        copyIfPresent(overrides, ENV_TARGET, tunnelOverrides, "Target");

        String[] lines = rawContent.split("\\R", -1);
        List<String> out = new ArrayList<>(lines.length + 12);

        String currentSection = null;
        boolean seenInterface = false;
        boolean seenPeer = false;
        boolean appliedTunnelSection = false;
        boolean inTargetTunnelSection = false;

        Map<String, String> pendingForCurrent = null;

        for (String line : lines) {
            String trimmed = line.trim();
            if (isSectionHeader(trimmed)) {
                flushPending(out, pendingForCurrent);
                pendingForCurrent = null;
                inTargetTunnelSection = false;

                currentSection = extractSectionName(trimmed);
                out.add(line);

                if ("interface".equals(currentSection) && !seenInterface) {
                    seenInterface = true;
                    pendingForCurrent = new LinkedHashMap<>(interfaceOverrides);
                } else if ("peer".equals(currentSection) && !seenPeer) {
                    seenPeer = true;
                    pendingForCurrent = new LinkedHashMap<>(peerOverrides);
                } else if (TUNNEL_SECTIONS.contains(currentSection) && !appliedTunnelSection
                    && !tunnelOverrides.isEmpty()) {
                    appliedTunnelSection = true;
                    inTargetTunnelSection = true;
                    pendingForCurrent = new LinkedHashMap<>(tunnelOverrides);
                }
                continue;
            }

            if (pendingForCurrent != null && !pendingForCurrent.isEmpty()) {
                String stripped = stripLeadingCommentMarker(trimmed);
                int eq = stripped.indexOf('=');
                if (eq > 0 && !trimmed.startsWith("#") && !trimmed.startsWith(";")) {
                    String key = stripped.substring(0, eq).trim();
                    String matchedCanonicalKey = findKeyIgnoreCase(pendingForCurrent, key);
                    if (matchedCanonicalKey != null) {
                        out.add(matchedCanonicalKey + " = " + pendingForCurrent.remove(matchedCanonicalKey));
                        continue;
                    }
                }
            }

            if (inTargetTunnelSection && pendingForCurrent != null && pendingForCurrent.isEmpty()) {
                inTargetTunnelSection = false;
            }
            out.add(line);
        }

        flushPending(out, pendingForCurrent);

        if (!seenInterface && !interfaceOverrides.isEmpty()) {
            out.add("");
            out.add("[Interface]");
            flushPending(out, interfaceOverrides);
        }
        if (!seenPeer && !peerOverrides.isEmpty()) {
            out.add("");
            out.add("[Peer]");
            flushPending(out, peerOverrides);
        }
        if (!appliedTunnelSection && !tunnelOverrides.isEmpty()) {
            out.add("");
            out.add("[TCPServerTunnel]");
            flushPending(out, tunnelOverrides);
        }

        return String.join("\n", out) + (rawContent.endsWith("\n") ? "" : "\n");
    }

    /**
     * Checks whether required credentials ({@code PrivateKey}, {@code PublicKey}, {@code Endpoint})
     * are missing or still contain placeholder values.
     */
    static String detectPlaceholderIssue(String content) {
        String section = null;
        String privateKey = null;
        String peerPublicKey = null;
        String endpoint = null;

        for (String rawLine : content.split("\\R")) {
            String line = stripInlineComment(rawLine).trim();
            if (line.isEmpty()) {
                continue;
            }
            if (isSectionHeader(line)) {
                section = extractSectionName(line);
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0 || section == null) {
                continue;
            }
            String key = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(eq + 1).trim();

            if ("interface".equals(section) && "privatekey".equals(key)) {
                privateKey = value;
            } else if ("peer".equals(section)) {
                if ("publickey".equals(key)) {
                    peerPublicKey = value;
                } else if ("endpoint".equals(key)) {
                    endpoint = value;
                }
            }
        }

        if (isPlaceholderOrBlank(privateKey)) {
            return "[Interface] PrivateKey is missing or still set to a placeholder value";
        }
        if (isPlaceholderOrBlank(peerPublicKey)) {
            return "[Peer] PublicKey is missing or still set to a placeholder value";
        }
        if (endpoint != null && isPlaceholderEndpoint(endpoint)) {
            return "[Peer] Endpoint is still set to an example placeholder (" + endpoint + ")";
        }
        return null;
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
        String lower = endpoint.toLowerCase(Locale.ROOT);
        return lower.contains("example.com")
            || lower.contains("example.org")
            || lower.contains("example.net")
            || isPlaceholderOrBlank(endpoint);
    }

    private static void copyIfPresent(
        Map<String, String> src,
        String envKey,
        Map<String, String> dst,
        String iniKey
    ) {
        String val = src.get(envKey);
        if (val != null) {
            dst.put(iniKey, val);
        }
    }

    private static void flushPending(List<String> out, Map<String, String> pending) {
        if (pending == null || pending.isEmpty()) {
            return;
        }
        // Insert before trailing blank lines so formatting remains neat.
        int insertAt = out.size();
        while (insertAt > 0 && out.get(insertAt - 1).isBlank()) {
            insertAt--;
        }
        List<String> additions = new ArrayList<>(pending.size());
        for (Map.Entry<String, String> entry : pending.entrySet()) {
            additions.add(entry.getKey() + " = " + entry.getValue());
        }
        out.addAll(insertAt, additions);
        pending.clear();
    }

    private static String findKeyIgnoreCase(Map<String, String> map, String target) {
        for (String key : map.keySet()) {
            if (key.equalsIgnoreCase(target)) {
                return key;
            }
        }
        return null;
    }

    private static boolean isSectionHeader(String trimmed) {
        return trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length() > 2;
    }

    private static String extractSectionName(String trimmedHeader) {
        return trimmedHeader.substring(1, trimmedHeader.length() - 1).trim().toLowerCase(Locale.ROOT);
    }

    private static String stripLeadingCommentMarker(String trimmed) {
        if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
            return trimmed.substring(1).trim();
        }
        return trimmed;
    }

    private static String stripInlineComment(String line) {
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

    private static void applyRestrictivePermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file, OWNER_READ_WRITE);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem (Windows, etc.); best effort.
            file.toFile().setReadable(false, false);
            file.toFile().setReadable(true, true);
            file.toFile().setWritable(false, false);
            file.toFile().setWritable(true, true);
        }
    }
}
