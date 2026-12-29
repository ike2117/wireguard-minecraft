package com.github.ike2117.wireguard.config;

import com.github.ike2117.wireguard.binary.BinaryExtractor;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Manages {@code wireproxy.conf} generation, environment variable overrides (for Docker/Pterodactyl),
 * strict client-only / loopback-only validation, and private ({@code 0600}) runtime snapshot creation.
 *
 * <p>This wrapper operates strictly as an outbound WireGuard client:
 * <ul>
 *   <li>Only {@code [Interface]}, {@code [Peer]}, {@code [TCPClientTunnel]}, and {@code [UDPProxyTunnel]}
 *       sections are permitted. Inbound/proxy sections ({@code [TCPServerTunnel]}, {@code [UDPServerTunnel]},
 *       {@code [Socks5]}, {@code [http]}, {@code [SNI]}, or unknown sections) are rejected.</li>
 *   <li>Fixed {@code [Interface] ListenPort} values are rejected so an ephemeral UDP port is always used.</li>
 *   <li>Every {@code [TCPClientTunnel]} and {@code [UDPProxyTunnel]} must bind to a numeric loopback address
 *       ({@code 127.0.0.0/8} or {@code [::1]}) and forward to a numeric {@code IP:port} target.</li>
 *   <li>Every valid launch writes a private ({@code 0600}) runtime snapshot inside {@code configDir} so
 *       edits to {@code wireproxy.conf} or a referenced {@code WGConfig} cannot bypass validation on watchdog
 *       restarts.</li>
 * </ul>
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

    /** Allowed sections in strict client-only mode. */
    private static final Set<String> ALLOWED_SECTIONS = Set.of(
        "",
        "interface",
        "peer",
        "tcpclienttunnel",
        "udpproxytunnel"
    );

    /** Client tunnel sections that {@code WG_BIND_ADDRESS} / {@code WG_TARGET} may override. */
    private static final Set<String> CLIENT_TUNNEL_SECTIONS = Set.of(
        "tcpclienttunnel",
        "udpproxytunnel"
    );

    public record ResolutionResult(
        boolean configured,
        Path effectiveConfigPath,
        String snapshotSha256,
        boolean temporaryRuntimeFile,
        boolean createdDefaultFile,
        String unconfiguredReason,
        List<String> warnings,
        Set<String> redactSecrets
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
     * Generates a default client-only {@code wireproxy.conf} if missing, applies any {@code WG_*}
     * environment overrides, enforces strict client-only / loopback-only validation, and writes a
     * private ({@code 0600}) runtime configuration snapshot for {@code wireproxy}.
     */
    public ResolutionResult prepareConfig(Path configDir) throws IOException {
        Objects.requireNonNull(configDir, "configDir");
        Files.createDirectories(configDir);

        Path configFile = configDir.resolve(CONFIG_FILE_NAME);
        rejectSymlink(configFile, CONFIG_FILE_NAME);

        boolean createdDefault = false;
        if (!Files.exists(configFile, LinkOption.NOFOLLOW_LINKS)) {
            writePrivateFile(configFile, defaultTemplate());
            createdDefault = true;
        } else if (!Files.isRegularFile(configFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException(CONFIG_FILE_NAME + " must be a regular file");
        }

        String content = readConfig(configFile);
        Map<String, String> activeEnv = collectActiveOverrides();
        if (!activeEnv.isEmpty()) {
            content = applyEnvOverrides(content, activeEnv);
        }

        List<Section> sections = parseSections(content);
        Set<String> redactSecrets = new LinkedHashSet<>();

        String wgConfig = sections.get(0).values().get("wgconfig");
        String inlinedDeviceContent = null;
        if (wgConfig != null) {
            for (String key : activeEnv.keySet()) {
                if (!key.equals(ENV_BIND_ADDRESS) && !key.equals(ENV_TARGET)) {
                    cleanupRuntimeConfig(configDir);
                    return unconfiguredResult(
                        configFile,
                        createdDefault,
                        key + " cannot be combined with WGConfig; set the value in the referenced file"
                    );
                }
            }
            if (wgConfig.startsWith("$") || wgConfig.isBlank()) {
                cleanupRuntimeConfig(configDir);
                return unconfiguredResult(
                    configFile,
                    createdDefault,
                    "WGConfig must be a static relative file path inside " + configDir.getFileName()
                );
            }
            Path wgFile;
            try {
                wgFile = resolveConfinedWgConfig(configDir, wgConfig);
            } catch (IOException e) {
                cleanupRuntimeConfig(configDir);
                return unconfiguredResult(configFile, createdDefault, e.getMessage());
            }
            inlinedDeviceContent = readConfig(wgFile);
        }

        List<Section> deviceSections = inlinedDeviceContent == null
            ? sections
            : parseSections(inlinedDeviceContent);

        String issue = findConfigurationIssue(sections, deviceSections, inlinedDeviceContent != null, redactSecrets);
        if (issue != null) {
            cleanupRuntimeConfig(configDir);
            return unconfiguredResult(configFile, createdDefault, issue);
        }

        // Always materialize a private 0600 snapshot with any WGConfig inlined so watchdog restarts
        // can never be bypassed by modifying wireproxy.conf or an external WGConfig while running.
        String snapshotContent = inlinedDeviceContent == null
            ? content
            : inlineWgConfig(content, inlinedDeviceContent);

        Path runtimeFile = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        rejectSymlink(runtimeFile, RUNTIME_CONFIG_FILE_NAME);
        writePrivateFile(runtimeFile, snapshotContent);
        String snapshotSha256 = BinaryExtractor.sha256(
            new ByteArrayInputStream(snapshotContent.getBytes(StandardCharsets.UTF_8))
        );
        return new ResolutionResult(
            true,
            runtimeFile,
            snapshotSha256,
            true,
            createdDefault,
            null,
            List.of(),
            Set.copyOf(redactSecrets)
        );
    }

    private static ResolutionResult unconfiguredResult(Path configFile, boolean createdDefault, String reason) {
        return new ResolutionResult(false, configFile, null, false, createdDefault, reason, List.of(), Set.of());
    }

    private static Path resolveConfinedWgConfig(Path configDir, String wgConfigValue) throws IOException {
        Path rawPath = Path.of(wgConfigValue);
        if (rawPath.isAbsolute()) {
            throw new IOException("WGConfig must be a relative path inside the config directory");
        }
        Path baseReal = configDir.toRealPath();
        Path candidate = configDir.resolve(rawPath).normalize();
        if (!candidate.toAbsolutePath().normalize().startsWith(configDir.toAbsolutePath().normalize())) {
            throw new IOException("WGConfig path escapes the config directory");
        }

        // Reject symlinks on every path component under configDir.
        Path relative = configDir.toAbsolutePath().normalize().relativize(candidate.toAbsolutePath().normalize());
        Path walk = configDir;
        for (Path part : relative) {
            walk = walk.resolve(part);
            if (Files.isSymbolicLink(walk)) {
                throw new IOException("WGConfig must not traverse or target a symbolic link: " + wgConfigValue);
            }
        }

        if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("WGConfig file is not readable: " + candidate.getFileName());
        }
        if (!Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS) || !Files.isReadable(candidate)) {
            throw new IOException("WGConfig file is not a readable regular file: " + candidate.getFileName());
        }
        Path candidateReal = candidate.toRealPath();
        if (!candidateReal.startsWith(baseReal)) {
            throw new IOException("WGConfig path escapes the config directory");
        }
        return candidate;
    }

    private static String inlineWgConfig(String outerContent, String wgContent) {
        List<String> filtered = new ArrayList<>();
        boolean topLevel = true;
        for (String line : outerContent.split("\\R", -1)) {
            if (sectionName(line) != null) {
                topLevel = false;
            }
            if (topLevel) {
                int delim = keyDelimiter(line);
                if (delim > 0 && line.substring(0, delim).trim().equalsIgnoreCase("wgconfig")) {
                    continue;
                }
            }
            filtered.add(line);
        }
        StringBuilder sb = new StringBuilder();
        sb.append(wgContent.stripTrailing()).append("\n\n");
        sb.append(String.join("\n", filtered).stripLeading());
        if (!sb.toString().endsWith("\n")) {
            sb.append('\n');
        }
        return sb.toString();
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

    private static void rejectSymlink(Path path, String description) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("Refusing to use symbolic link for " + description + ": " + path.toAbsolutePath());
        }
    }

    /**
     * Atomically writes {@code content} so that it is never readable by other users: on POSIX file systems
     * {@link Files#createTempFile} creates the file as {@code 0600} before any secret is written to it.
     */
    private static void writePrivateFile(Path target, String content) throws IOException {
        rejectSymlink(target, target.getFileName().toString());
        Path temp = Files.createTempFile(target.getParent(), ".wireproxy-", ".tmp");
        try {
            Files.writeString(temp, content, StandardCharsets.UTF_8);
            rejectSymlink(target, target.getFileName().toString());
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
        Path runtime = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        if (Files.isSymbolicLink(runtime)) {
            return;
        }
        try {
            Files.deleteIfExists(runtime);
        } catch (IOException ignored) {
            // Best-effort cleanup
        }
    }

    public static String defaultTemplate() {
        return """
            # WireGuard Minecraft (wireproxy) client-only configuration
            # Allowed sections: [Interface], [Peer], [TCPClientTunnel], [UDPProxyTunnel].
            # Inbound server/proxy sections and fixed [Interface] ListenPort values are rejected.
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

            # Optional: Outbound TCP client tunnel (numeric loopback bind only -> remote WireGuard peer)
            # [TCPClientTunnel]
            # BindAddress = 127.0.0.1:25566
            # Target = 10.66.66.1:25565

            # Optional: Outbound UDP proxy tunnel (numeric loopback bind only -> remote WireGuard peer)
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
     * client-only tunnel sections and comments. Never creates inbound server sections.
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

        boolean interfacePending = !interfaceOverrides.isEmpty();
        boolean peerPending = !peerOverrides.isEmpty();
        boolean tunnelPending = !tunnelOverrides.isEmpty();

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
                } else if (tunnelPending && CLIENT_TUNNEL_SECTIONS.contains(section)) {
                    tunnelPending = false;
                    pending = tunnelOverrides;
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
            // Only create a client-only tunnel section; strict validation checks numeric loopback BindAddress
            // and numeric Target before startup is allowed.
            appendSection(out, "TCPClientTunnel", tunnelOverrides);
        }

        String result = String.join("\n", out);
        return result.endsWith("\n") ? result : result + "\n";
    }

    /**
     * Enforces strict client-only / loopback-only policy and outbound field validation.
     * Never includes key material in the returned description.
     */
    private String findConfigurationIssue(
        List<Section> outerSections,
        List<Section> deviceSections,
        boolean usedExternalWgConfig,
        Set<String> redactSecrets
    ) {
        // 1. Strict section allowlist on outer config.
        for (Section section : outerSections) {
            if (!ALLOWED_SECTIONS.contains(section.name())) {
                return "Section [" + section.name() + "] is not allowed in client-only mode "
                    + "(allowed: [Interface], [Peer], [TCPClientTunnel], [UDPProxyTunnel])";
            }
        }
        // If WGConfig was used, only [Interface] and [Peer] are allowed inside the referenced file.
        if (usedExternalWgConfig) {
            for (Section section : deviceSections) {
                if (!section.name().isEmpty()
                    && !section.name().equals("interface")
                    && !section.name().equals("peer")) {
                    return "Section [" + section.name() + "] is not allowed inside WGConfig "
                        + "(only [Interface] and [Peer] are permitted)";
                }
            }
        }

        // 2. Validate [Interface] and [Peer] sections.
        int interfaces = 0;
        Section iface = null;
        List<Section> peers = new ArrayList<>();
        for (Section section : deviceSections) {
            if (section.name().equals("interface")) {
                interfaces++;
                iface = section;
            } else if (section.name().equals("peer")) {
                peers.add(section);
            }
        }
        if (interfaces == 0) {
            return keyIssue("[Interface] PrivateKey", null, redactSecrets);
        }
        if (interfaces > 1) {
            return "exactly one [Interface] section is allowed";
        }
        String listenPort = iface.values().get("listenport");
        if (listenPort != null && !listenPort.isBlank()) {
            return "[Interface] ListenPort is not allowed in client-only mode (an ephemeral UDP port is used)";
        }
        String mtu = iface.values().get("mtu");
        if (mtu != null && !mtu.isBlank()) {
            if (mtu.startsWith("$") || !isIntInRange(mtu, 576, 65535)) {
                return "[Interface] MTU must be an integer between 576 and 65535";
            }
        }
        String issue = keyIssue("[Interface] PrivateKey", iface.values().get("privatekey"), redactSecrets);
        if (issue != null) {
            return issue;
        }
        if (peers.isEmpty()) {
            return keyIssue("[Peer] PublicKey", null, redactSecrets);
        }

        for (Section peer : peers) {
            issue = keyIssue("[Peer] PublicKey", peer.values().get("publickey"), redactSecrets);
            if (issue == null && peer.values().containsKey("presharedkey")) {
                issue = keyIssue("[Peer] PresharedKey", peer.values().get("presharedkey"), redactSecrets);
            }
            if (issue != null) {
                return issue;
            }
            String endpoint = peer.values().get("endpoint");
            issue = validatePeerEndpoint(endpoint);
            if (issue != null) {
                return issue;
            }
            String keepalive = peer.values().get("persistentkeepalive");
            if (keepalive != null && !keepalive.isBlank()) {
                if (keepalive.startsWith("$") || !isIntInRange(keepalive, 0, 65535)) {
                    return "[Peer] PersistentKeepalive must be an integer between 0 and 65535";
                }
            }
        }

        // 3. Validate every client tunnel section: numeric loopback BindAddress + numeric IP:port Target.
        for (Section section : outerSections) {
            if (CLIENT_TUNNEL_SECTIONS.contains(section.name())) {
                String label = section.name().equals("tcpclienttunnel") ? "[TCPClientTunnel]" : "[UDPProxyTunnel]";
                String bindAddress = section.values().get("bindaddress");
                issue = validateLoopbackBindAddress(label, bindAddress);
                if (issue != null) {
                    return issue;
                }
                String target = section.values().get("target");
                issue = validateNumericHostPort(label + " Target", target, false);
                if (issue != null) {
                    return issue;
                }
            }
        }
        return null;
    }

    private String keyIssue(String name, String configuredValue, Set<String> redactSecrets) {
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
                redactSecrets.add(value);
                return null;
            }
        } catch (IllegalArgumentException ignored) {
            // Reported below without echoing the value.
        }
        return name + " is not a valid WireGuard key (expected 32 bytes encoded as base64)";
    }

    private static String validatePeerEndpoint(String endpoint) {
        if (endpoint == null || endpoint.isBlank()) {
            return "[Peer] Endpoint is required in client-only mode";
        }
        if (endpoint.startsWith("$")) {
            return "[Peer] Endpoint must not use $VAR expansion; specify host:port explicitly";
        }
        if (isPlaceholderEndpoint(endpoint)) {
            return "[Peer] Endpoint is still set to an example placeholder (" + endpoint + ")";
        }
        HostPort parsed = parseHostPort(endpoint);
        if (parsed == null || parsed.host().isEmpty() || !isPort(parsed.port())) {
            return "[Peer] Endpoint must be in host:port or [ipv6]:port format with port 1-65535";
        }
        if (parsed.bracketedIpv6() && parseIpv6Literal(parsed.host()) == null) {
            return "[Peer] Endpoint contains an invalid bracketed IPv6 literal";
        }
        if (!parsed.bracketedIpv6() && parsed.host().indexOf(':') >= 0) {
            return "[Peer] IPv6 Endpoint must be bracketed as [ipv6]:port";
        }
        return null;
    }

    private static String validateLoopbackBindAddress(String sectionLabel, String bindAddress) {
        return validateNumericHostPort(sectionLabel + " BindAddress", bindAddress, true);
    }

    private static String validateNumericHostPort(String fieldLabel, String value, boolean requireLoopback) {
        if (value == null || value.isBlank()) {
            return fieldLabel + " is required";
        }
        if (value.startsWith("$") || value.contains("$")) {
            return fieldLabel + " must be a literal numeric address without $VAR expansion";
        }
        HostPort parsed = parseHostPort(value);
        if (parsed == null || parsed.host().isEmpty() || !isPort(parsed.port())) {
            return fieldLabel + " must be a numeric IP:port (or [::1]:port) with port 1-65535";
        }
        if (parsed.bracketedIpv6()) {
            Inet6Address ipv6 = parseIpv6Literal(parsed.host());
            if (ipv6 == null) {
                return fieldLabel + " must use a valid numeric IPv6 literal";
            }
            if (requireLoopback && !ipv6.isLoopbackAddress()) {
                return fieldLabel + " must bind to a numeric loopback address (127.0.0.0/8 or [::1])";
            }
            return null;
        }
        int[] octets = parseIpv4Literal(parsed.host());
        if (octets == null) {
            return requireLoopback
                ? fieldLabel + " must bind to a numeric loopback address (127.0.0.0/8 or [::1]); hostnames and wildcards are not allowed"
                : fieldLabel + " must use a numeric IPv4:port or [IPv6]:port";
        }
        if (requireLoopback && octets[0] != 127) {
            return fieldLabel + " must bind to a numeric loopback address (127.0.0.0/8 or [::1])";
        }
        return null;
    }

    private record HostPort(String host, String port, boolean bracketedIpv6) {}

    private static HostPort parseHostPort(String raw) {
        String s = raw.trim();
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close <= 1 || close + 2 > s.length() || s.charAt(close + 1) != ':') {
                return null;
            }
            return new HostPort(s.substring(1, close), s.substring(close + 2), true);
        }
        int colon = s.lastIndexOf(':');
        if (colon <= 0 || colon == s.length() - 1) {
            return null;
        }
        if (s.indexOf(':') != colon) {
            return null;
        }
        return new HostPort(s.substring(0, colon), s.substring(colon + 1), false);
    }

    private static int[] parseIpv4Literal(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        int[] octets = new int[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            for (int c = 0; c < p.length(); c++) {
                if (p.charAt(c) < '0' || p.charAt(c) > '9') {
                    return null;
                }
            }
            int v = Integer.parseInt(p);
            if (v < 0 || v > 255) {
                return null;
            }
            octets[i] = v;
        }
        return octets;
    }

    private static Inet6Address parseIpv6Literal(String host) {
        if (host.isEmpty() || host.indexOf(':') < 0) {
            return null;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex && c != ':' && c != '.') {
                return null;
            }
        }
        try {
            InetAddress addr = InetAddress.getByName(host);
            return (addr instanceof Inet6Address ipv6) ? ipv6 : null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static boolean isPort(String value) {
        return isIntInRange(value, 1, 65535);
    }

    private static boolean isIntInRange(String value, int min, int max) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        try {
            int n = Integer.parseInt(value);
            return n >= min && n <= max;
        } catch (NumberFormatException e) {
            return false;
        }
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
