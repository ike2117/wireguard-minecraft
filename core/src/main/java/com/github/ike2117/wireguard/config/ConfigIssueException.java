package com.github.ike2117.wireguard.config;

/** A configuration the operator has to fix. The message must never contain configured values. */
final class ConfigIssueException extends Exception {
    private static final long serialVersionUID = 1L;

    ConfigIssueException(String message) {
        super(message);
    }
}
