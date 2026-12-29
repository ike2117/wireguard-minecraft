package com.github.ike2117.wireguard.config;

import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Manages {@code wireproxy.conf} generation, raw passthrough, environment variable overrides
 * (for Docker/Pterodactyl deployments), and validation of placeholder or malformed settings.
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

    /** Tunnel sections understood by wireproxy that {@code WG_BIND_ADDRESS} / {@code WG_TARGET} may override. */
    private static final Set<String> TUNNEL_SECTIONS = Set.of(
        "tcpservertunnel",
        "tcpclienttunnel",
        "udpproxytunnel"
    );

    public record ResolutionResult(
        boolean configured,
        Path effectiveConfigPath,
        boolean temporaryRuntimeFile,
        boolean createdDefaultFile,
        String unconfiguredReason,
        List<String> warnings
    ) {}

    /** One INI section with lower-cased keys; the first occurrence of a key wins, as in wireproxy. */
    private record Section(String name, Map<String, String> values) {}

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
            writePrivateFile(configFile, defaultTemplate());
            createdDefault = true;
        }

        String content = readConfig(configFile);
        Map<String, String> activeEnv = collectActiveOverrides();
        if (!activeEnv.isEmpty()) {
            content = applyEnvOverrides(content, activeEnv);
        }

        List<Section> sections = parseSections(content);
        List<String> warnings = unsupportedSectionWarnings(sections);
        String issue = findConfigurationIssue(sections, configDir, activeEnv);
        if (issue != null) {
            cleanupRuntimeConfig(configDir);
            return new ResolutionResult(false, configFile, false, createdDefault, issue, warnings);
        }

        if (activeEnv.isEmpty()) {
            cleanupRuntimeConfig(configDir);
            return new ResolutionResult(true, configFile, false, createdDefault, null, warnings);
        }

        Path runtimeFile = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        writePrivateFile(runtimeFile, content);
        return new ResolutionResult(true, runtimeFile, true, createdDefault, null, warnings);
    }

    private static String readConfig(Path file) throws IOException {
        try {
            String content = Files.readString(file, StandardCharsets.UTF_8);
            // Windows editors may prepend a byte order mark, which wireproxy accepts too.
            return content.startsWith("\uFEFF") ? content.substring(1) : content;
        } catch (CharacterCodingException e) {
            throw new IOException(file.getFileName() + " is not valid UTF-8 text", e);
        }
    }

    /**
     * Atomically writes {@code content} so that it is never readable by other users: on POSIX file systems
     * {@link Files#createTempFile} creates the file as {@code 0600} before any secret is written to it.
     */
    private static void writePrivateFile(Path target, String content) throws IOException {
        Path temp = Files.createTempFile(target.getParent(), ".wireproxy-", ".tmp");
        try {
            Files.writeString(temp, content, StandardCharsets.UTF_8);
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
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

            # Expose the local Minecraft server (127.0.0.1:25565) on port 25565 of this WireGuard address:
            [TCPServerTunnel]
            ListenPort = 25565
            Target = 127.0.0.1:25565

            # Optional: RCON (TCP 25575)
            # [TCPServerTunnel]
            # ListenPort = 25575
            # Target = 127.0.0.1:25575

            # Optional: Outbound TCP tunnel to a remote mesh peer / proxy service
            # [TCPClientTunnel]
            # BindAddress = 127.0.0.1:25566
            # Target = 10.66.66.1:25565

            # Optional: Outbound UDP tunnel (e.g. a remote Query or Simple Voice Chat port).
            # wireproxy cannot expose local UDP services to the WireGuard network.
            # [UDPProxyTunnel]
            # BindAddress = 127.0.0.1:24454
            # Target = 10.66.66.1:24454
            # InactivityTimeout = 60
            """;
    }

    private Map<String, String> collectActiveOverrides() throws IOException {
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

    private void putIfPresent(Map<String, String> map, String key) throws IOException {
        String value = env.get(key);
        if (value != null && !value.isBlank()) {
            if (value.trim().chars().anyMatch(Character::isISOControl)) {
                throw new IOException(key + " must be a single line without control characters");
            }
            map.put(key, value.trim());
        }
    }

    /**
     * Applies environment variable overrides into the raw {@code wireproxy.conf} text while preserving
     * all unrelated sections, comments, and arbitrary {@code wireproxy} directives.
     */
    static String applyEnvOverrides(String rawContent, Map<String, String> overrides) throws IOException {
        Map<String, String> interfaceOverrides = new LinkedHashMap<>();
        copyIfPresent(overrides, ENV_PRIVATE_KEY, interfaceOverrides, "PrivateKey");
        copyIfPresent(overrides, ENV_ADDRESS, interfaceOverrides, "Address");
        copyIfPresent(overrides, ENV_MTU, interfaceOverrides, "MTU");

        Map<String, String> peerOverrides = new LinkedHashMap<>();
        copyIfPresent(overrides, ENV_PEER_PUBLIC_KEY, peerOverrides, "PublicKey");
        copyIfPresent(overrides, ENV_PRESHARED_KEY, peerOverrides, "PresharedKey");
        copyIfPresent(overrides, ENV_ENDPOINT, peerOverrides, "Endpoint");
        copyIfPresent(overrides, ENV_KEEPALIVE, peerOverrides, "PersistentKeepalive");

        boolean interfacePending = !interfaceOverrides.isEmpty();
        boolean peerPending = !peerOverrides.isEmpty();
        boolean tunnelPending = overrides.containsKey(ENV_BIND_ADDRESS) || overrides.containsKey(ENV_TARGET);

        List<String> out = new ArrayList<>();
        Map<String, String> pending = Map.of();
        int sectionStart = 0;

        for (String line : rawContent.split("\\R", -1)) {
            String section = sectionName(line);
            if (section != null) {
                insertPending(out, sectionStart, pending);
                pending = Map.of();
                out.add(line);
                sectionStart = out.size();

                if (interfacePending && section.equals("interface")) {
                    interfacePending = false;
                    pending = interfaceOverrides;
                } else if (peerPending && section.equals("peer")) {
                    peerPending = false;
                    pending = peerOverrides;
                } else if (tunnelPending && TUNNEL_SECTIONS.contains(section)) {
                    tunnelPending = false;
                    pending = tunnelOverrides(section, overrides);
                }
                continue;
            }

            int delimiter = keyDelimiter(line);
            String key = delimiter < 0 ? null : findKeyIgnoreCase(pending, line.substring(0, delimiter).trim());
            out.add(key == null ? line : key + " = " + pending.remove(key));
        }
        insertPending(out, sectionStart, pending);

        if (interfacePending) {
            appendSection(out, "Interface", interfaceOverrides);
        }
        if (peerPending) {
            appendSection(out, "Peer", peerOverrides);
        }
        if (tunnelPending) {
            appendSection(out, "TCPServerTunnel", tunnelOverrides("tcpservertunnel", overrides));
        }

        String result = String.join("\n", out);
        return result.endsWith("\n") ? result : result + "\n";
    }

    /** {@code [TCPServerTunnel]} listens on a port of the WireGuard address and has no {@code BindAddress}. */
    private static Map<String, String> tunnelOverrides(String section, Map<String, String> overrides)
        throws IOException {
        Map<String, String> result = new LinkedHashMap<>();
        String bindAddress = overrides.get(ENV_BIND_ADDRESS);
        if (bindAddress != null) {
            if (section.equals("tcpservertunnel")) {
                String port = bindAddress.substring(bindAddress.lastIndexOf(':') + 1).trim();
                if (!isPort(port)) {
                    throw new IOException(ENV_BIND_ADDRESS + " must end in a port between 1 and 65535");
                }
                result.put("ListenPort", port);
            } else {
                result.put("BindAddress", bindAddress);
            }
        }
        copyIfPresent(overrides, ENV_TARGET, result, "Target");
        return result;
    }

    private static boolean isPort(String value) {
        try {
            int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static List<String> unsupportedSectionWarnings(List<Section> sections) {
        List<String> warnings = new ArrayList<>();
        for (Section section : sections) {
            if (section.name().equals("udpservertunnel") || section.name().equals("udpclienttunnel")) {
                warnings.add(
                    "wireproxy has no [" + section.name() + "] section and ignores it. Use [UDPProxyTunnel] for "
                        + "outbound UDP; exposing local UDP services over WireGuard is not supported by wireproxy."
                );
            }
        }
        return warnings;
    }

    /**
     * Finds missing, placeholder or malformed settings that would make wireproxy exit immediately.
     * Never includes key material in the returned description.
     */
    private String findConfigurationIssue(List<Section> sections, Path configDir, Map<String, String> activeEnv)
        throws IOException {
        List<Section> device = sections;
        String wgConfig = sections.get(0).values().get("wgconfig");
        if (wgConfig != null) {
            // wireproxy reads [Interface] and [Peer] from this file instead.
            for (String key : activeEnv.keySet()) {
                if (!key.equals(ENV_BIND_ADDRESS) && !key.equals(ENV_TARGET)) {
                    return key + " cannot be combined with WGConfig; set the value in the referenced file";
                }
            }
            Path wgFile = configDir.resolve(wgConfig);
            if (!Files.isReadable(wgFile)) {
                return "WGConfig file is not readable: " + wgFile;
            }
            device = parseSections(readConfig(wgFile));
        }

        String privateKey = null;
        int interfaces = 0;
        List<Section> peers = new ArrayList<>();
        for (Section section : device) {
            if (section.name().equals("interface")) {
                interfaces++;
                privateKey = section.values().get("privatekey");
            } else if (section.name().equals("peer")) {
                peers.add(section);
            }
        }
        if (interfaces > 1) {
            return "exactly one [Interface] section is allowed";
        }
        String issue = keyIssue("[Interface] PrivateKey", privateKey);
        if (issue != null) {
            return issue;
        }
        if (peers.isEmpty()) {
            return keyIssue("[Peer] PublicKey", null);
        }
        for (Section peer : peers) {
            issue = keyIssue("[Peer] PublicKey", peer.values().get("publickey"));
            if (issue == null && peer.values().containsKey("presharedkey")) {
                issue = keyIssue("[Peer] PresharedKey", peer.values().get("presharedkey"));
            }
            String endpoint = peer.values().get("endpoint");
            if (issue == null && endpoint != null && isPlaceholderEndpoint(endpoint)) {
                issue = "[Peer] Endpoint is still set to an example placeholder (" + endpoint + ")";
            }
            if (issue != null) {
                return issue;
            }
        }
        for (Section section : sections) {
            if (section.name().equals("tcpservertunnel")
                && (section.values().getOrDefault("listenport", "").isBlank()
                    || section.values().getOrDefault("target", "").isBlank())) {
                return "[TCPServerTunnel] requires ListenPort and Target (wireproxy has no BindAddress option here)";
            }
        }
        return null;
    }

    private String keyIssue(String name, String configuredValue) {
        String value = configuredValue;
        if (value != null && value.startsWith("$") && !name.endsWith("PresharedKey")) {
            // wireproxy expands these references itself.
            value = env.get(value.substring(1));
            if (value == null) {
                return name + " references an unset environment variable";
            }
        }
        if (isPlaceholderOrBlank(value)) {
            return name + " is missing or still set to a placeholder value";
        }
        try {
            if (Base64.getDecoder().decode(value).length == 32 && value.length() == 44) {
                return null;
            }
        } catch (IllegalArgumentException ignored) {
            // Reported below without echoing the value.
        }
        return name + " is not a valid WireGuard key (expected 32 bytes encoded as base64)";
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

    /** Parses {@code content} the way wireproxy's INI library does; the first section holds top-level keys. */
    private static List<Section> parseSections(String content) {
        List<Section> sections = new ArrayList<>();
        sections.add(new Section("", new LinkedHashMap<>()));
        for (String line : content.split("\\R")) {
            String name = sectionName(line);
            if (name != null) {
                sections.add(new Section(name, new LinkedHashMap<>()));
                continue;
            }
            int delimiter = keyDelimiter(line);
            if (delimiter > 0) {
                sections.get(sections.size() - 1).values().putIfAbsent(
                    line.substring(0, delimiter).trim().toLowerCase(Locale.ROOT),
                    parseValue(line.substring(delimiter + 1).trim())
                );
            }
        }
        return sections;
    }

    private static String parseValue(String raw) {
        if (raw.length() > 1 && "\"'`".indexOf(raw.charAt(0)) >= 0) {
            int closing = raw.indexOf(raw.charAt(0), 1);
            if (closing > 0) {
                return raw.substring(1, closing);
            }
        }
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) == '#' || raw.charAt(i) == ';') {
                return raw.substring(0, i).trim();
            }
        }
        return raw;
    }

    /** Lower-cased section name if {@code line} is a header (a trailing comment is allowed), else {@code null}. */
    private static String sectionName(String line) {
        String trimmed = line.trim();
        int closing = trimmed.lastIndexOf(']');
        return trimmed.startsWith("[") && closing > 0
            ? trimmed.substring(1, closing).trim().toLowerCase(Locale.ROOT)
            : null;
    }

    /** Index of the key/value delimiter ({@code =} or {@code :}), or {@code -1} for comments and other lines. */
    private static int keyDelimiter(String line) {
        String trimmed = line.trim();
        if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
            return -1;
        }
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) == '=' || line.charAt(i) == ':') {
                return i;
            }
        }
        return -1;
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

    /** Inserts overrides the section did not define yet directly below its header. */
    private static void insertPending(List<String> out, int sectionStart, Map<String, String> pending) {
        List<String> additions = new ArrayList<>();
        pending.forEach((key, value) -> additions.add(key + " = " + value));
        out.addAll(sectionStart, additions);
    }

    private static void appendSection(List<String> out, String name, Map<String, String> values) {
        out.add("");
        out.add("[" + name + "]");
        insertPending(out, out.size(), values);
    }

    private static String findKeyIgnoreCase(Map<String, String> map, String target) {
        for (String key : map.keySet()) {
            if (key.equalsIgnoreCase(target)) {
                return key;
            }
        }
        return null;
    }
}
