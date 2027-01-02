package com.github.ike2117.wireguard;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Asks one {@code wireproxy} process for the round-trip time to its peers, over its stdin and stdout
 * ({@code --rtt-stdio}, see wireproxy/README.md). Unlike a port, other local users cannot reach those.
 *
 * <p>Never blocks, not even if the process stops reading its stdin. Callers share a running measurement and results of up to
 * {@link #CACHE_DURATION}, so that repeated commands cannot flood the tunnel.
 */
final class TunnelRttChannel {
    static final String FLAG = "--rtt-stdio";
    private static final Duration CACHE_DURATION = Duration.ofSeconds(5);
    /** Pings, and then a handshake, which WireGuard delays by up to 5 seconds, take up to 13 seconds. */
    private static final long TIMEOUT_SECONDS = 15;
    private static final long HELP_TIMEOUT_SECONDS = 5;

    private final OutputStream requests;
    private int requestId;
    private List<TunnelRtt> results = new ArrayList<>();
    private CompletableFuture<List<TunnelRtt>> measurement;
    private long finishedNanos;
    /** At most one request is written at a time, so that a stuck process cannot pile up threads. */
    private boolean writing;

    TunnelRttChannel(OutputStream requests) {
        this.requests = requests;
    }

    /**
     * Whether a {@code wireproxy} binary lists the option in its help. Its exit code would not tell, since it is
     * {@code 0} for unknown options as well.
     */
    static boolean isSupported(Path binary) throws InterruptedException {
        Process process = null;
        try {
            process = new ProcessBuilder(binary.toAbsolutePath().toString(), "--help").redirectErrorStream(true).start();
            return process.waitFor(HELP_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                && new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).contains(FLAG);
        } catch (IOException e) {
            return false; // Measuring is optional. If the binary is broken, its launch reports that.
        } finally {
            if (process != null) {
                process.destroyForcibly();
            }
        }
    }

    synchronized CompletableFuture<List<TunnelRtt>> measure() {
        if (measurement != null) {
            boolean recent = System.nanoTime() - finishedNanos < CACHE_DURATION.toNanos();
            if (!measurement.isDone() || recent && !measurement.isCompletedExceptionally()) {
                return measurement;
            }
        }
        if (writing) {
            return CompletableFuture.failedFuture(new TimeoutException("wireproxy does not read its stdin"));
        }
        requestId++;
        results = new ArrayList<>();
        measurement = new CompletableFuture<List<TunnelRtt>>().orTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        writing = true;
        byte[] request = (requestId + "\n").getBytes(StandardCharsets.UTF_8);
        CompletableFuture<List<TunnelRtt>> requested = measurement;
        Thread writer = new Thread(() -> write(request, requested), "wireguard-rtt-request");
        writer.setDaemon(true);
        writer.start();
        return measurement;
    }

    /** Without the lock, since this blocks if the pipe is full. */
    private void write(byte[] request, CompletableFuture<List<TunnelRtt>> requested) {
        boolean stopped = false;
        try {
            requests.write(request);
            requests.flush();
        } catch (IOException e) {
            stopped = true; // Nobody reads the pipe any more.
        }
        synchronized (this) {
            writing = false;
        }
        if (stopped) {
            requested.completeExceptionally(stopped());
        }
    }

    /** Takes a line from stdout, or returns {@code false} if it does not belong to this protocol. */
    boolean accept(String line) {
        String[] fields = line.split(" ");
        if (fields.length < 3 || !fields[0].equals("rtt")) {
            return false;
        }
        CompletableFuture<List<TunnelRtt>> finished;
        List<TunnelRtt> finishedResults;
        synchronized (this) {
            if (!fields[1].equals(Integer.toString(requestId))) {
                return true; // the late answer to a request that timed out
            }
            if (!fields[2].equals("done")) {
                TunnelRtt result = parse(fields);
                if (result != null) {
                    results.add(result);
                }
                return result != null;
            }
            finishedNanos = System.nanoTime();
            finished = measurement;
            finishedResults = List.copyOf(results);
        }
        // Outside the lock, since this runs the callbacks.
        if (finishedResults.isEmpty()) {
            finished.completeExceptionally(new IOException("wireproxy reported no peers"));
        } else {
            finished.complete(finishedResults);
        }
        return true;
    }

    /** Fails a running measurement, because the process ended. */
    void close() {
        CompletableFuture<List<TunnelRtt>> running;
        synchronized (this) {
            running = measurement;
        }
        if (running != null) {
            running.completeExceptionally(stopped());
        }
    }

    private static IOException stopped() {
        return new IOException("wireproxy stopped");
    }

    private static TunnelRtt parse(String[] fields) {
        try {
            return switch (fields[2]) {
                case "icmp" -> new TunnelRtt(
                    TunnelRtt.Kind.PING, fields[3], millis(fields[6]) + " ms avg",
                    millis(fields[5]) + "-" + millis(fields[7]) + " ms, ping " + fields[4], null);
                case "handshake" -> new TunnelRtt(
                    TunnelRtt.Kind.HANDSHAKE, fields[3], millis(fields[4]) + " ms", "handshake",
                    System.nanoTime() - (long) (Double.parseDouble(fields[5]) * 1e9));
                case "unreachable" -> new TunnelRtt(
                    TunnelRtt.Kind.UNREACHABLE, fields[3], "unreachable", "no ping or handshake reply", null);
                case "ignored" -> new TunnelRtt(
                    TunnelRtt.Kind.IGNORED, fields[3], "not measured", "peer has this server's own key", null);
                default -> null;
            };
        } catch (NumberFormatException | ArrayIndexOutOfBoundsException e) {
            return null;
        }
    }

    /** @param millis time between two log lines, which a pause of this JVM or of the log falsifies */
    static TunnelRtt estimate(String peer, double millis, long handshakeNanos) {
        return new TunnelRtt(
            TunnelRtt.Kind.ESTIMATE, peer, "~" + format(millis) + " ms (est.)", "log handshake", handshakeNanos);
    }

    private static String millis(String value) {
        return format(Double.parseDouble(value));
    }

    private static String format(double millis) {
        return String.format(Locale.ROOT, "%.1f", millis);
    }
}
