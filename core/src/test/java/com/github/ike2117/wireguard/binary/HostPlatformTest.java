package com.github.ike2117.wireguard.binary;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class HostPlatformTest {
    @Test
    void normalizesSupportedLinuxAndWindowsPlatforms() {
        assertEquals(HostPlatform.LINUX_AMD64, HostPlatform.detect("Linux", "amd64"));
        assertEquals(HostPlatform.LINUX_AMD64, HostPlatform.detect("Linux", "x86_64"));
        assertEquals(HostPlatform.LINUX_AMD64, HostPlatform.detect("GNU/Linux", "x64"));
        assertEquals("/bin/linux-amd64/wireproxy", HostPlatform.LINUX_AMD64.resourcePath());
        assertTrue(HostPlatform.LINUX_AMD64.isPosix());

        assertEquals(HostPlatform.LINUX_ARM64, HostPlatform.detect("Linux", "aarch64"));
        assertEquals(HostPlatform.LINUX_ARM64, HostPlatform.detect("Linux", "arm64"));
        assertEquals("/bin/linux-arm64/wireproxy", HostPlatform.LINUX_ARM64.resourcePath());
        assertTrue(HostPlatform.LINUX_ARM64.isPosix());

        assertEquals(HostPlatform.WINDOWS_AMD64, HostPlatform.detect("Windows 11", "amd64"));
        assertEquals(HostPlatform.WINDOWS_AMD64, HostPlatform.detect("Windows Server 2022", "x86_64"));
        assertEquals("/bin/windows-amd64/wireproxy.exe", HostPlatform.WINDOWS_AMD64.resourcePath());
        assertFalse(HostPlatform.WINDOWS_AMD64.isPosix());
    }

    @Test
    void rejectsUnsupportedPlatformsWithClearMessage() {
        UnsupportedPlatformException mac = assertThrows(
            UnsupportedPlatformException.class,
            () -> HostPlatform.detect("Mac OS X", "aarch64")
        );
        assertTrue(mac.getMessage().contains("Mac OS X"));
        assertTrue(mac.getMessage().contains("linux-amd64"));

        assertThrows(UnsupportedPlatformException.class, () -> HostPlatform.detect("Linux", "riscv64"));
        assertThrows(UnsupportedPlatformException.class, () -> HostPlatform.detect("Windows 11", "arm64"));
        assertThrows(UnsupportedPlatformException.class, () -> HostPlatform.detect("FreeBSD", "amd64"));
        assertThrows(UnsupportedPlatformException.class, () -> HostPlatform.detect("Darwin", "x86_64"));
    }
}
