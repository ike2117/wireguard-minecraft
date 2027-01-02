package com.github.ike2117.wireguard.binary;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

/**
 * Finds out whether a {@code wireproxy} binary knows {@code [UDPServerTunnel]}.
 *
 * <p>wireproxy ignores sections it does not know, so releases without this feature (v1.1.3 and older) would run
 * without the UDP ports and without any message. Its config test mode ({@code -n}) opens no connections, and only a
 * binary that reads the section objects to an invalid {@code ListenPort}. This works for any build, unlike a check
 * of the version number.
 */
public final class UdpServerTunnelProbe {
    private static final long TIMEOUT_SECONDS = 10;

    /** The keys are 32 zero bytes, and nothing is ever sent to the endpoint. */
    private static final String CONFIG = """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 127.0.0.1/32

        [Peer]
        PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Endpoint = 127.0.0.1:1
        AllowedIPs = 127.0.0.1/32

        [UDPServerTunnel]
        ListenPort = %s
        Target = 127.0.0.1:1
        InactivityTimeout = 60
        """;

    private UdpServerTunnelProbe() {}

    /** Returns the path of a binary after checking that it may be run. */
    @FunctionalInterface
    public interface VerifiedBinary {
        Path verify() throws IOException;
    }

    /**
     * @param binary asked before each run, since the binary may have changed during the one before
     * @param workDir writable directory for a temporary config file
     * @throws IOException if the binary cannot be run or rejects even a valid config
     */
    public static boolean isSupported(VerifiedBinary binary, Path workDir) throws IOException, InterruptedException {
        if (acceptsListenPort(binary.verify(), workDir, "invalid")) {
            return false;
        }
        Path verified = binary.verify();
        if (!acceptsListenPort(verified, workDir, "1")) {
            throw new IOException("could not check whether wireproxy supports [UDPServerTunnel]: " + verified);
        }
        return true;
    }

    private static boolean acceptsListenPort(Path binary, Path workDir, String listenPort)
        throws IOException, InterruptedException {
        Path config = Files.createTempFile(workDir, ".wireproxy-probe-", ".tmp");
        Process process = null;
        try {
            Files.writeString(config, CONFIG.formatted(listenPort), StandardCharsets.UTF_8);
            process = new ProcessBuilder(
                binary.toAbsolutePath().toString(), "-n", "-c", config.toAbsolutePath().toString()
            )
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                throw new IOException("wireproxy did not finish its config test within " + TIMEOUT_SECONDS + "s");
            }
            return process.exitValue() == 0;
        } finally {
            if (process != null) {
                process.destroyForcibly();
            }
            Files.deleteIfExists(config);
        }
    }
}
