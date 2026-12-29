package com.github.ike2117.wireguard;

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
    FAILED
}
