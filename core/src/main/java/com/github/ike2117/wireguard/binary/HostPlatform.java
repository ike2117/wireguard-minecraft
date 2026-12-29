package com.github.ike2117.wireguard.binary;

import java.nio.file.Path;
import java.util.Locale;

/**
 * Normalized OS/architecture targets for bundled {@code wireproxy} executables.
 */
public enum HostPlatform {
    LINUX_AMD64("linux", "amd64", "wireproxy", true),
    LINUX_ARM64("linux", "arm64", "wireproxy", true),
    WINDOWS_AMD64("windows", "amd64", "wireproxy.exe", false);

    private final String os;
    private final String arch;
    private final String binaryName;
    private final boolean posix;

    HostPlatform(String os, String arch, String binaryName, boolean posix) {
        this.os = os;
        this.arch = arch;
        this.binaryName = binaryName;
        this.posix = posix;
    }

    public String os() {
        return os;
    }

    public String arch() {
        return arch;
    }

    public String id() {
        return os + "-" + arch;
    }

    public String binaryName() {
        return binaryName;
    }

    public boolean isPosix() {
        return posix;
    }

    /**
     * Classpath resource location inside the JAR, e.g. {@code /bin/linux-amd64/wireproxy}.
     */
    public String resourcePath() {
        return "/bin/" + id() + "/" + binaryName;
    }

    /**
     * Relative extraction target underneath the plugin/mod config directory.
     */
    public Path relativeTargetPath() {
        return Path.of("bin", binaryName);
    }

    /**
     * Detects the current host platform from {@code os.name} and {@code os.arch}.
     */
    public static HostPlatform detect() {
        return detect(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
    }

    /**
     * Normalizes raw {@code os.name} and {@code os.arch} strings into a supported {@link HostPlatform}.
     */
    public static HostPlatform detect(String rawOsName, String rawOsArch) {
        String osNorm = normalizeOs(rawOsName);
        String archNorm = normalizeArch(rawOsArch);

        if (osNorm != null && archNorm != null) {
            for (HostPlatform candidate : values()) {
                if (candidate.os.equals(osNorm) && candidate.arch.equals(archNorm)) {
                    return candidate;
                }
            }
        }
        throw new UnsupportedPlatformException(
            rawOsName,
            rawOsArch,
            "Unsupported platform (os.name='" + rawOsName + "', os.arch='" + rawOsArch
                + "'). Supported platforms: linux-amd64, linux-arm64, windows-amd64."
        );
    }

    private static String normalizeOs(String rawOsName) {
        if (rawOsName == null) {
            return null;
        }
        String lower = rawOsName.trim().toLowerCase(Locale.ROOT);
        if (lower.contains("linux")) {
            return "linux";
        }
        if (lower.startsWith("windows")) {
            return "windows";
        }
        return null;
    }

    private static String normalizeArch(String rawOsArch) {
        if (rawOsArch == null) {
            return null;
        }
        String lower = rawOsArch.trim().toLowerCase(Locale.ROOT);
        return switch (lower) {
            case "amd64", "x86_64", "x64" -> "amd64";
            case "aarch64", "arm64" -> "arm64";
            default -> null;
        };
    }
}
