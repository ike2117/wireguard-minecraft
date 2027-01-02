package com.github.ike2117.wireguard.config;

import com.github.ike2117.wireguard.binary.BinaryExtractor;
import com.github.ike2117.wireguard.config.DeviceKeyStore.DeviceKey;
import com.github.ike2117.wireguard.config.StrictIniParser.Section;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Manages {@code wireproxy.conf} generation, environment variable overrides (for Docker/Pterodactyl),
 * strict validation, and private ({@code 0600}) runtime snapshot creation.
 *
 * <p>This host is always the WireGuard peer that dials out, and nothing on it is reachable through the tunnel
 * unless a server tunnel opts in:
 * <ul>
 *   <li>Only {@code [Interface]}, {@code [Peer]}, {@code [TCPClientTunnel]}, {@code [UDPProxyTunnel]},
 *       {@code [TCPServerTunnel]}, and {@code [UDPServerTunnel]} sections are permitted. General proxy sections
 *       ({@code [Socks5]}, {@code [http]}, {@code [SNI]}) and unknown sections are rejected.</li>
 *   <li>Each {@code [TCPServerTunnel]} and {@code [UDPServerTunnel]} opens one port to the WireGuard side. It must
 *       forward to numeric loopback, and every {@code [Peer]} then needs a narrow {@code AllowedIPs}.</li>
 *   <li>Fixed {@code [Interface] ListenPort} values are rejected so an ephemeral UDP port is always used.</li>
 *   <li>Every {@code [TCPClientTunnel]} and {@code [UDPProxyTunnel]} must bind to a numeric loopback address
 *       ({@code 127.0.0.0/8} or {@code [::1]}) and forward to a numeric {@code IP:port} target.</li>
 *   <li>Every valid launch writes a private ({@code 0600}) runtime snapshot inside {@code configDir} so
 *       edits to {@code wireproxy.conf} or a referenced {@code WGConfig} cannot bypass validation on watchdog
 *       restarts. It is generated from the validated {@link ClientConfig}; source text is never copied.</li>
 * </ul>
 *
 * <p>A configuration without a private key gets one from {@link DeviceKeyStore}. Its public key is shown in a
 * comment of {@code wireproxy.conf}, the only thing ever changed in that file after its creation.
 *
 * <p>Secret values ({@code PrivateKey}, {@code PresharedKey}) are never logged or included in error messages.
 */
public final class WireProxyConfigManager {
    public static final String CONFIG_FILE_NAME = "wireproxy.conf";
    public static final String PRIVATE_KEY_FILE_NAME = DeviceKeyStore.PRIVATE_KEY_FILE_NAME;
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

    /** Environment variable to {@code [Interface]} directive. */
    private static final Map<String, String> INTERFACE_OVERRIDES = Map.of(
        ENV_PRIVATE_KEY, "privatekey",
        ENV_ADDRESS, "address",
        ENV_MTU, "mtu"
    );
    /** Environment variable to directive of the first {@code [Peer]}. */
    private static final Map<String, String> PEER_OVERRIDES = Map.of(
        ENV_PEER_PUBLIC_KEY, "publickey",
        ENV_PRESHARED_KEY, "presharedkey",
        ENV_ENDPOINT, "endpoint",
        ENV_KEEPALIVE, "persistentkeepalive"
    );
    /** Environment variable to directive of the first client tunnel. */
    private static final Map<String, String> TUNNEL_OVERRIDES = Map.of(
        ENV_BIND_ADDRESS, "bindaddress",
        ENV_TARGET, "target"
    );

    /** Value of {@code PrivateKey} in default files of earlier versions; counts as no key. */
    private static final String PRIVATE_KEY_PLACEHOLDER = "REPLACE_WITH_YOUR_PRIVATE_KEY";

    /** {@code publicKey} belongs to the private key in use; {@code null} if there is none or it is unknown. */
    public record ResolutionResult(
        boolean configured,
        Path effectiveConfigPath,
        String snapshotSha256,
        boolean temporaryRuntimeFile,
        boolean createdDefaultFile,
        String unconfiguredReason,
        List<String> warnings,
        Set<String> redactSecrets,
        boolean usesUdpServerTunnel,
        String publicKey,
        boolean createdKey
    ) {}

    private final Map<String, String> env;

    public WireProxyConfigManager() {
        this(System.getenv());
    }

    public WireProxyConfigManager(Map<String, String> env) {
        this.env = Objects.requireNonNull(env, "env");
    }

    /**
     * Generates a default outbound-only {@code wireproxy.conf} if missing, applies any {@code WG_*}
     * environment overrides, generates a key pair if none is configured, enforces strict validation, and writes a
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
        ClientConfig config;
        String snapshotContent;
        DeviceKey key = null;
        List<String> warnings = new ArrayList<>();
        try {
            List<Section> sections = assembleSections(configDir, content);
            boolean generate = needsGeneratedKey(sections);
            try {
                key = resolveKey(configDir, sections, generate);
            } finally {
                updatePublicKeyComment(configFile, content, key, generate, warnings);
            }
            config = ClientConfig.from(sections, env);
            snapshotContent = config.render();
            // The rendered document as a whole must mean exactly what was validated.
            if (!config.equals(ClientConfig.from(StrictIniParser.parse(snapshotContent, "snapshot"), Map.of()))) {
                throw new IOException("Runtime configuration snapshot does not match the validated configuration");
            }
        } catch (ConfigIssueException e) {
            cleanupRuntimeConfig(configDir);
            return new ResolutionResult(
                false,
                configFile,
                null,
                false,
                createdDefault,
                e.getMessage(),
                List.copyOf(warnings),
                Set.of(),
                false,
                key == null ? null : key.publicKey(),
                key != null && key.created()
            );
        }

        // Always materialize a private 0600 snapshot so watchdog restarts can never be bypassed by
        // modifying wireproxy.conf or an external WGConfig while running.
        Path runtimeFile = configDir.resolve(RUNTIME_CONFIG_FILE_NAME);
        writePrivateFile(runtimeFile, snapshotContent);
        String snapshotSha256 = BinaryExtractor.sha256(
            new ByteArrayInputStream(snapshotContent.getBytes(StandardCharsets.UTF_8))
        );
        warnings.addAll(config.warnings());
        return new ResolutionResult(
            true,
            runtimeFile,
            snapshotSha256,
            true,
            createdDefault,
            null,
            List.copyOf(warnings),
            config.secrets(),
            config.usesUdpServerTunnel(),
            key.publicKey(),
            key.created()
        );
    }

    /** Whether the only {@code [Interface]} has no key at all. Any other value, even an invalid one, is the operator's. */
    private static boolean needsGeneratedKey(List<Section> sections) {
        List<Section> interfaces = interfaces(sections);
        if (interfaces.size() != 1) {
            return false;
        }
        String configured = interfaces.get(0).values().get("privatekey");
        return configured == null || configured.isBlank() || configured.equals(PRIVATE_KEY_PLACEHOLDER);
    }

    private static List<Section> interfaces(List<Section> sections) {
        return sections.stream().filter(section -> section.name().equals(StrictIniParser.INTERFACE)).toList();
    }

    /**
     * Puts the stored or newly generated key into a configuration that has none. Returns {@code null} if there is
     * no {@code [Interface]}, which validation reports afterwards.
     */
    private DeviceKey resolveKey(Path configDir, List<Section> sections, boolean generate)
        throws IOException, ConfigIssueException {
        List<Section> interfaces = interfaces(sections);
        if (interfaces.isEmpty()) {
            return null;
        }
        if (interfaces.size() > 1) {
            throw new ConfigIssueException("exactly one [Interface] section is allowed");
        }
        Map<String, String> values = interfaces.get(0).values();
        if (!generate) {
            return DeviceKeyStore.useConfigured(configDir, ClientConfig.privateKey(values, env));
        }
        DeviceKey key = DeviceKeyStore.loadOrCreate(configDir);
        values.put("privatekey", key.privateKey());
        return key;
    }

    /**
     * Keeps the comment with the public key accurate. It is only added for a generated key; a file with a key of
     * the operator is left alone unless it already has the comment. The tunnel does not depend on it, so a file
     * that cannot be written, such as a read-only mount, only causes a warning.
     */
    private static void updatePublicKeyComment(
        Path configFile,
        String content,
        DeviceKey key,
        boolean generated,
        List<String> warnings
    ) {
        try {
            String original = decode(configFile, readBytes(configFile));
            String updated = PublicKeyComment.update(original, key == null ? null : key.publicKey(), generated);
            if (updated.equals(original)) {
                return;
            }
            // Moving a new file into place would also replace a write-protected one.
            if (!Files.isWritable(configFile)) {
                throw new AccessDeniedException(CONFIG_FILE_NAME);
            }
            // The comment must never change what the file means, nor undo an edit made in the meantime.
            if (!withoutByteOrderMark(original).equals(content)
                || !StrictIniParser.parse(withoutByteOrderMark(updated), CONFIG_FILE_NAME)
                    .equals(StrictIniParser.parse(content, CONFIG_FILE_NAME))) {
                throw new IOException("the file changed in the meantime");
            }
            write(configFile, updated, true, permissionsOf(configFile));
        } catch (IOException | ConfigIssueException | SecurityException e) {
            warnings.add("Could not update the public key comment in " + CONFIG_FILE_NAME
                + " (" + e.getClass().getSimpleName() + "); it may be missing or out of date");
        }
    }

    /** Assembles outer file, optional {@code WGConfig} and environment overrides, still without validation. */
    private List<Section> assembleSections(Path configDir, String content) throws IOException, ConfigIssueException {
        List<Section> sections = StrictIniParser.parse(content, CONFIG_FILE_NAME);
        Map<String, String> overrides = collectActiveOverrides();

        String wgConfig = sections.get(0).values().get("wgconfig");
        if (wgConfig != null) {
            for (String key : overrides.keySet()) {
                if (!TUNNEL_OVERRIDES.containsKey(key)) {
                    throw new ConfigIssueException(
                        key + " cannot be combined with WGConfig; set the value in the referenced file"
                    );
                }
            }
            if (sections.stream().anyMatch(WireProxyConfigManager::isDeviceSection)) {
                throw new ConfigIssueException(
                    "WGConfig cannot be combined with [Interface] or [Peer] sections in " + CONFIG_FILE_NAME
                );
            }
            List<Section> assembled = loadDeviceSections(configDir, wgConfig);
            assembled.addAll(sections.subList(1, sections.size()));
            sections = assembled;
        }

        applyOverrides(sections, overrides, INTERFACE_OVERRIDES, Set.of(StrictIniParser.INTERFACE));
        applyOverrides(sections, overrides, PEER_OVERRIDES, Set.of(StrictIniParser.PEER));
        applyOverrides(
            sections,
            overrides,
            TUNNEL_OVERRIDES,
            Set.of(StrictIniParser.TCP_CLIENT_TUNNEL, StrictIniParser.UDP_PROXY_TUNNEL)
        );
        return sections;
    }

    /**
     * Reads a referenced WGConfig, which may contain nothing but [Interface] and [Peer] sections. Errors never
     * include the configured path, because the value may be a misplaced key.
     */
    private static List<Section> loadDeviceSections(Path configDir, String wgConfig)
        throws IOException, ConfigIssueException {
        if (wgConfig.startsWith("$") || wgConfig.isBlank()) {
            throw new ConfigIssueException(
                "WGConfig must be a static relative file path inside " + configDir.getFileName()
            );
        }
        Path wgFile;
        try {
            wgFile = resolveConfinedWgConfig(configDir, wgConfig);
        } catch (IOException | SecurityException e) {
            // JDK exceptions carry the path in their message.
            throw new ConfigIssueException("WGConfig file could not be resolved");
        } catch (InvalidPathException e) {
            throw new ConfigIssueException("WGConfig is not a valid file path");
        }
        String content;
        try {
            content = readConfig(wgFile);
        } catch (IOException | SecurityException e) {
            throw new ConfigIssueException("WGConfig file could not be read as UTF-8 text");
        }
        List<Section> device = StrictIniParser.parse(content, "WGConfig file");
        if (!device.get(0).values().isEmpty()) {
            throw new ConfigIssueException("WGConfig file must not contain a nested WGConfig reference");
        }
        for (Section section : device.subList(1, device.size())) {
            if (!isDeviceSection(section)) {
                throw new ConfigIssueException("WGConfig file may only contain [Interface] and [Peer] sections");
            }
        }
        return device;
    }

    private static boolean isDeviceSection(Section section) {
        return section.name().equals(StrictIniParser.INTERFACE) || section.name().equals(StrictIniParser.PEER);
    }

    private static Path resolveConfinedWgConfig(Path configDir, String wgConfigValue)
        throws IOException, ConfigIssueException {
        Path rawPath = Path.of(wgConfigValue);
        if (rawPath.isAbsolute()) {
            throw new ConfigIssueException("WGConfig must be a relative path inside the config directory");
        }
        Path baseReal = configDir.toRealPath();
        Path candidate = configDir.resolve(rawPath).normalize();
        if (!candidate.toAbsolutePath().normalize().startsWith(configDir.toAbsolutePath().normalize())) {
            throw new ConfigIssueException("WGConfig path escapes the config directory");
        }

        // Reject symlinks on every path component under configDir.
        Path relative = configDir.toAbsolutePath().normalize().relativize(candidate.toAbsolutePath().normalize());
        Path walk = configDir;
        for (Path part : relative) {
            walk = walk.resolve(part);
            if (Files.isSymbolicLink(walk)) {
                throw new ConfigIssueException("WGConfig must not traverse or target a symbolic link");
            }
        }

        if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
            throw new ConfigIssueException("WGConfig file does not exist or is not accessible");
        }
        if (!Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS) || !Files.isReadable(candidate)) {
            throw new ConfigIssueException("WGConfig file is not a readable regular file");
        }
        Path candidateReal = candidate.toRealPath();
        if (!candidateReal.startsWith(baseReal)) {
            throw new ConfigIssueException("WGConfig path escapes the config directory");
        }
        return candidate;
    }

    /** Reads a config file without following a symlink swapped in after the earlier path checks. */
    static String readConfig(Path file) throws IOException {
        return withoutByteOrderMark(decode(file, readBytes(file)));
    }

    private static byte[] readBytes(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return in.readAllBytes();
        }
    }

    /** Windows editors may prepend a byte order mark, which wireproxy accepts too. */
    private static String withoutByteOrderMark(String content) {
        return content.startsWith("\uFEFF") ? content.substring(1) : content;
    }

    private static String decode(Path file, byte[] bytes) throws IOException {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IOException(file.getFileName() + " is not valid UTF-8 text", e);
        }
    }

    static void rejectSymlink(Path path, String description) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("Refusing to use symbolic link for " + description + ": " + path.toAbsolutePath());
        }
    }

    private static Set<PosixFilePermission> permissionsOf(Path file) throws IOException {
        try {
            return Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS);
        } catch (UnsupportedOperationException e) {
            return null;
        }
    }

    /**
     * Atomically writes {@code content} so that it is never readable by other users: on POSIX file systems
     * {@link Files#createTempFile} creates the file as {@code 0600} before any secret is written to it.
     */
    static void writePrivateFile(Path target, String content) throws IOException {
        write(target, content, true, null);
    }

    /** Like {@link #writePrivateFile}, but fails if {@code target} exists, and the content survives a power loss. */
    static void createPrivateFile(Path target, String content) throws IOException {
        write(target, content, false, null);
    }

    /** @param permissions POSIX permissions instead of {@code 0600}, or {@code null} */
    private static void write(Path target, String content, boolean replace, Set<PosixFilePermission> permissions)
        throws IOException {
        rejectSymlink(target, target.getFileName().toString());
        Path temp = Files.createTempFile(target.getParent(), ".wireproxy-", ".tmp");
        try {
            try (FileChannel out = FileChannel.open(temp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer bytes = ByteBuffer.wrap(content.getBytes(StandardCharsets.UTF_8));
                while (bytes.hasRemaining()) {
                    out.write(bytes);
                }
                out.force(true);
            }
            if (permissions != null) {
                Files.setPosixFilePermissions(temp, permissions);
            }
            rejectSymlink(target, target.getFileName().toString());
            if (!replace) {
                // An atomic move would replace a file that exists.
                Files.move(temp, target);
                return;
            }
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
            # WireGuard Minecraft (wireproxy) configuration
            # This host dials out, and nothing on it is reachable through the tunnel by default.
            # To open a local TCP or UDP port to a remote proxy such as mc-proxy, see "Inbound Ports" in the README.
            # General proxy sections and fixed [Interface] ListenPort values are rejected.
            # Container/Pterodactyl deployments may override values via environment variables:
            #   WG_PRIVATE_KEY, WG_PEER_PUBLIC_KEY, WG_PRESHARED_KEY, WG_ENDPOINT,
            #   WG_ADDRESS, WG_MTU, WG_KEEPALIVE, WG_BIND_ADDRESS, WG_TARGET
            #
            # NEVER commit real private keys or preshared keys to version control!

            [Interface]
            # The private key is generated on the first start and kept in wireguard.key. Back that file up.
            # To use a key of your own instead, add: PrivateKey = <your key>
            Address = 10.10.0.2/32
            MTU = 1420

            [Peer]
            PublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY
            # PresharedKey = OPTIONAL_PRESHARED_KEY
            Endpoint = wg.example.com:51820
            AllowedIPs = 10.10.0.1/32
            PersistentKeepalive = 25

            # Optional: Outbound TCP client tunnel (numeric loopback bind only -> remote WireGuard peer)
            # [TCPClientTunnel]
            # BindAddress = 127.0.0.1:25566
            # Target = 10.10.0.1:25565

            # Optional: Outbound UDP proxy tunnel (numeric loopback bind only -> remote WireGuard peer)
            # [UDPProxyTunnel]
            # BindAddress = 127.0.0.1:24454
            # Target = 10.10.0.1:24454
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
     * Sets overridden directives on the first section named in {@code sectionNames}. If there is none, a
     * section is added (for tunnels a {@code [TCPClientTunnel]}); validation still decides whether it is allowed.
     */
    private static void applyOverrides(
        List<Section> sections,
        Map<String, String> overrides,
        Map<String, String> directives,
        Set<String> sectionNames
    ) {
        Map<String, String> values = new LinkedHashMap<>();
        directives.forEach((variable, directive) -> {
            if (overrides.containsKey(variable)) {
                values.put(directive, overrides.get(variable));
            }
        });
        if (values.isEmpty()) {
            return;
        }
        for (Section section : sections) {
            if (sectionNames.contains(section.name())) {
                section.values().putAll(values);
                return;
            }
        }
        String created = sectionNames.size() == 1 ? sectionNames.iterator().next() : StrictIniParser.TCP_CLIENT_TUNNEL;
        sections.add(new Section(created, values));
    }
}
