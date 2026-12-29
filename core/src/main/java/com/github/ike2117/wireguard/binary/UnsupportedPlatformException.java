package com.github.ike2117.wireguard.binary;

/**
 * Thrown when the current OS/architecture pair is not supported by bundled wireproxy binaries.
 */
public final class UnsupportedPlatformException extends RuntimeException {
    private final String osName;
    private final String osArch;

    public UnsupportedPlatformException(String osName, String osArch, String message) {
        super(message);
        this.osName = osName;
        this.osArch = osArch;
    }

    public String osName() {
        return osName;
    }

    public String osArch() {
        return osArch;
    }
}
