package com.github.ike2117.wireguard.config;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses the small, unambiguous INI subset this wrapper supports and rejects everything else.
 *
 * <p>The result is only ever used to build a {@link ClientConfig}; source text is never forwarded to
 * wireproxy, so differences from its more lenient {@code go-ini} parser cannot smuggle settings past
 * validation. Errors name the line, never its text, because a malformed line may be a misplaced key.
 */
final class StrictIniParser {
    static final String TOP_LEVEL = "";
    static final String INTERFACE = "interface";
    static final String PEER = "peer";
    static final String TCP_CLIENT_TUNNEL = "tcpclienttunnel";
    static final String UDP_PROXY_TUNNEL = "udpproxytunnel";
    static final String TCP_SERVER_TUNNEL = "tcpservertunnel";
    static final String UDP_SERVER_TUNNEL = "udpservertunnel";

    /** Directives of wireproxy that are allowed per section. */
    private static final Map<String, Set<String>> SCHEMA = Map.of(
        TOP_LEVEL, Set.of("wgconfig"),
        INTERFACE, Set.of("privatekey", "address", "dns", "mtu"),
        PEER, Set.of("publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"),
        TCP_CLIENT_TUNNEL, Set.of("bindaddress", "target"),
        UDP_PROXY_TUNNEL, Set.of("bindaddress", "target", "inactivitytimeout"),
        TCP_SERVER_TUNNEL, Set.of("listenport", "target"),
        UDP_SERVER_TUNNEL, Set.of("listenport", "target", "inactivitytimeout")
    );
    private static final Set<String> SHELL_HOOKS = Set.of("preup", "postup", "predown", "postdown");
    /** Unsupported sections that are safe to name in an error. */
    private static final Set<String> KNOWN_FORBIDDEN_SECTIONS = Set.of(
        "socks5", "http", "sni", "stdiotunnel", "resolve"
    );

    private static final Pattern SECTION_HEADER = Pattern.compile("\\[([A-Za-z0-9]+)][ \\t]*(?:[#;].*)?", Pattern.DOTALL);
    private static final Pattern DIRECTIVE_NAME = Pattern.compile("[A-Za-z]+");
    private static final Pattern QUOTED_VALUE =
        Pattern.compile("([\"'])([^\"'`#;\\\\]*)\\1(?:[ \\t]+[#;].*)?", Pattern.DOTALL);

    /** One section with lower-cased name and directive names. The first parsed section holds top-level keys. */
    record Section(String name, Map<String, String> values) {}

    private final String source;

    private StrictIniParser(String source) {
        this.source = source;
    }

    /** @param source file description used in error messages */
    static List<Section> parse(String content, String source) throws ConfigIssueException {
        return new StrictIniParser(source).parse(content);
    }

    private List<Section> parse(String content) throws ConfigIssueException {
        List<Section> sections = new ArrayList<>();
        Section current = new Section(TOP_LEVEL, new LinkedHashMap<>());
        sections.add(current);

        String[] lines = content.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int number = i + 1;
            String line = lines[i].endsWith("\r") ? lines[i].substring(0, lines[i].length() - 1) : lines[i];
            if (line.chars().anyMatch(c -> c != '\t' && Character.isISOControl(c))) {
                throw issue(number, "contains control characters");
            }
            line = trimBlanks(line);
            if (line.isEmpty() || isCommentStart(line.charAt(0))) {
                continue;
            }
            if (line.charAt(0) == '[') {
                current = new Section(parseSectionName(line, number), new LinkedHashMap<>());
                sections.add(current);
            } else {
                parseDirective(line, number, current);
            }
        }
        return sections;
    }

    private String parseSectionName(String line, int number) throws ConfigIssueException {
        Matcher header = SECTION_HEADER.matcher(line);
        if (!header.matches()) {
            throw issue(number, "has a malformed section header");
        }
        String name = header.group(1).toLowerCase(Locale.ROOT);
        if (!SCHEMA.containsKey(name)) {
            throw issue(
                number,
                "has a section " + (KNOWN_FORBIDDEN_SECTIONS.contains(name) ? "[" + name + "] " : "")
                    + "that is not allowed (allowed: [Interface], "
                    + "[Peer], [TCPClientTunnel], [UDPProxyTunnel], [TCPServerTunnel], [UDPServerTunnel])"
            );
        }
        return name;
    }

    private void parseDirective(String line, int number, Section section) throws ConfigIssueException {
        int delimiter = 0;
        while (delimiter < line.length() && line.charAt(delimiter) != '=' && line.charAt(delimiter) != ':') {
            delimiter++;
        }
        if (delimiter == line.length()) {
            throw issue(number, "is not a 'Name = value' directive");
        }
        String name = trimBlanks(line.substring(0, delimiter));
        if (!DIRECTIVE_NAME.matcher(name).matches()) {
            throw issue(number, "has an invalid directive name (quotes, spaces and non-ASCII characters are not allowed)");
        }
        String key = name.toLowerCase(Locale.ROOT);
        if (key.equals("listenport") && !SCHEMA.get(section.name()).contains(key)) {
            throw issue(number, "sets ListenPort, which is only allowed in [TCPServerTunnel] and [UDPServerTunnel] "
                + "(WireGuard itself always uses an ephemeral UDP port)");
        }
        if (SHELL_HOOKS.contains(key)) {
            throw issue(number, "sets a shell hook (PreUp/PostUp/PreDown/PostDown), which is not allowed");
        }
        if (key.equals("wgconfig") && !section.name().equals(TOP_LEVEL)) {
            throw issue(number, "sets WGConfig inside a section; it is only allowed before the first section");
        }
        if (!SCHEMA.get(section.name()).contains(key)) {
            throw issue(
                number,
                section.name().equals(TOP_LEVEL)
                    ? "has a directive outside any section (only WGConfig is allowed there)"
                    : "has a directive that is not supported in its section"
            );
        }
        // wireproxy silently ignores all but the first occurrence.
        if (section.values().putIfAbsent(key, parseValue(line.substring(delimiter + 1), number)) != null) {
            throw issue(number, "repeats a directive of the same section (use one comma-separated list instead)");
        }
    }

    private String parseValue(String text, int number) throws ConfigIssueException {
        String raw = trimBlanks(text);
        if (raw.isEmpty() || isCommentStart(raw.charAt(0))) {
            return "";
        }
        String value;
        Matcher quoted = QUOTED_VALUE.matcher(raw);
        if (quoted.matches()) {
            value = quoted.group(2);
        } else {
            int end = 0;
            while (end < raw.length() && !isCommentStart(raw.charAt(end))) {
                end++;
            }
            if (end < raw.length() && !isBlank(raw.charAt(end - 1))) {
                throw issue(number, "has an ambiguous '#' or ';' (put a space before inline comments)");
            }
            value = trimBlanks(raw.substring(0, end));
            if (value.chars().anyMatch(c -> c == '"' || c == '\'' || c == '`') || value.endsWith("\\")) {
                throw issue(number, "has ambiguous quoting or a line continuation");
            }
        }
        if (value.chars().anyMatch(c -> c > '~')) {
            throw issue(number, "has non-ASCII characters in its value");
        }
        return value;
    }

    private ConfigIssueException issue(int line, String problem) {
        return new ConfigIssueException(source + " line " + line + " " + problem);
    }

    private static boolean isCommentStart(char c) {
        return c == '#' || c == ';';
    }

    private static boolean isBlank(char c) {
        return c == ' ' || c == '\t';
    }

    /** Trims ASCII spaces and tabs only, so any other whitespace is reported instead of ignored. */
    private static String trimBlanks(String text) {
        int start = 0;
        int end = text.length();
        while (start < end && isBlank(text.charAt(start))) {
            start++;
        }
        while (end > start && isBlank(text.charAt(end - 1))) {
            end--;
        }
        return text.substring(start, end);
    }
}
