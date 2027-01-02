package com.github.ike2117.wireguard.config;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The comment in {@code wireproxy.conf} that shows the public key of this host. WireGuard has no directive for it:
 * {@code [Peer] PublicKey} is the key of the remote side.
 */
final class PublicKeyComment {
    static final String LABEL = "# Your public key (give this to the proxy):";
    /** Shown instead of a key that is no longer known to be the one in use. */
    static final String UNKNOWN = "(unknown)";

    /** Groups: everything up to the key, the key, anything the operator wrote after it. */
    private static final Pattern LINE = Pattern.compile(
        "(?m)^([ \\t]*" + Pattern.quote(LABEL) + "[ \\t]*)([^\\s]*)"
    );

    private PublicKeyComment() {}

    /**
     * Sets the key in existing comments and changes nothing else. If there is none and {@code insert} is set, adds
     * one below the {@code [Interface]} header, or at the top if the section is in another file.
     *
     * @param publicKey the key in use, or {@code null} if unknown
     */
    static String update(String content, String publicKey, boolean insert) {
        if (content.startsWith("\uFEFF")) {
            return "\uFEFF" + update(content.substring(1), publicKey, insert); // has to stay the first character
        }
        String shown = publicKey == null ? UNKNOWN : publicKey;
        Matcher comment = LINE.matcher(content);
        if (comment.find()) {
            return comment.replaceAll(match ->
                Matcher.quoteReplacement(match.group(1).stripTrailing() + " " + shown));
        }
        if (!insert || publicKey == null) {
            return content;
        }
        String newline = content.contains("\r\n") ? "\r\n" : "\n";
        String line = LABEL + " " + shown;
        int start = 0;
        while (start < content.length()) {
            int end = content.indexOf('\n', start);
            String current = content.substring(start, end < 0 ? content.length() : end);
            if (current.strip().toLowerCase(Locale.ROOT).startsWith("[" + StrictIniParser.INTERFACE + "]")) {
                return end < 0
                    ? content + newline + line
                    : content.substring(0, end + 1) + line + newline + content.substring(end + 1);
            }
            if (end < 0) {
                break;
            }
            start = end + 1;
        }
        return line + newline + content;
    }
}
