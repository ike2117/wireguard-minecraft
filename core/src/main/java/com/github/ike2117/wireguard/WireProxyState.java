package com.github.ike2117.wireguard;

import java.util.Locale;

/**
 * Lifecycle state of the managed {@code wireproxy} subprocess.
 */
public enum WireProxyState {
    STOPPED,
    UNCONFIGURED,
    STARTING,
    RUNNING,
    RESTARTING,
    STOPPING,
    FAILED;

    /** The state in words, for replies to admins. */
    public String label() {
        return this == UNCONFIGURED ? "not configured" : name().toLowerCase(Locale.ROOT);
    }
}
