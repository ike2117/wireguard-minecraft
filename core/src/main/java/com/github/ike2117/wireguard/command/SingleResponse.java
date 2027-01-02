package com.github.ike2117.wireguard.command;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Runs a command for RCON, which takes what was replied when the command returns as the whole response. It puts
 * replies together without line breaks, and a later one would become a part of the response to another command.
 */
public final class SingleResponse {
    /** Also true if the command has just finished, which cannot be told from one that will still reply. */
    static final String MAY_CONTINUE =
        "Any further replies go to the server log.\nFor the current state, run status in a few seconds.";

    private final Consumer<String> log;
    private List<String> lines = new ArrayList<>();

    private SingleResponse(Consumer<String> log) {
        this.log = log;
    }

    /**
     * @param response called once, on this thread
     * @param log gets the replies that come too late for the response, on any thread
     * @param command runs the command with the given replies. Its result is done after the last reply.
     */
    public static void run(
        Consumer<String> response,
        Consumer<String> log,
        Function<Consumer<String>, CompletableFuture<?>> command
    ) {
        SingleResponse replies = new SingleResponse(log);
        boolean finished = command.apply(replies::add).isDone();
        List<String> lines = replies.close();
        if (!finished) {
            lines.add(MAY_CONTINUE);
        }
        response.accept(String.join("\n", lines));
    }

    private void add(String line) {
        synchronized (this) {
            if (lines != null) {
                lines.add(line);
                return;
            }
        }
        log.accept(line);
    }

    private synchronized List<String> close() {
        List<String> all = lines;
        lines = null;
        return all;
    }
}
