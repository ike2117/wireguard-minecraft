# Patched wireproxy

Release JARs bundle [wireproxy](https://github.com/windtf/wireproxy) built from a pinned upstream commit plus [server-tunnels.patch](server-tunnels.patch). The latest upstream release, v1.1.3, has no inbound UDP. The commit and the Go version are set in [gradle.properties](../gradle.properties).

The patch is based on [pull request #227](https://github.com/windtf/wireproxy/pull/227) by Brayden Habets (commit `6c5fd3b`), which was open and unreviewed at that time. It is under wireproxy's own ISC license.

## Differences from the pull request

Taken: the `[UDPServerTunnel]` section and its model of one local socket per remote IP and port. Left out: everything about SOCKS5, because this project never uses it.

Changed for `[UDPServerTunnel]`:

- At most 1024 sessions per section, shared by all interface addresses. At the limit, new sources are dropped and existing sessions keep working.
- `InactivityTimeout` is 60 by default and has to be between 1 and 86400. In the pull request, the default is to never expire.
- Only datagrams from the remote side keep a session open, so a target that keeps sending cannot hold it forever. The downside is that a remote client which only receives loses its session after `InactivityTimeout`, unless it sends something in between. mc-proxy differs here: it also counts replies. Replies have a write deadline for the same reason.
- If the target is not running, the session stays and the datagrams are dropped. The pull request opened a new socket and logged an error for each one.
- Fixed: a datagram could be lost if its session expired at the same moment, and reading from a closed listener was retried in a busy loop.
- `ListenPort = 0` is rejected, and errors that remote traffic can trigger are logged at most once in 10 seconds.

Changed for `[TCPServerTunnel]`:

- At most 1024 connections per section, and a 5 second limit for connecting to the target.
- If one side finishes sending, the other can still finish too (half-close). Upstream closes both directions at once.

Added: the option `--rtt-stdio`, which the mod uses for its tunnel RTT (`rtt.go`).

- For each line on stdin, it measures the round-trip time to all peers and prints one line per peer to stdout. Logs still go to stderr. Nothing listens on a port, so only the parent process can ask, and the Landlock rules stay as they are.
- It pings an address inside the tunnel if it knows one, and otherwise starts a WireGuard handshake. wireguard-go has no hook for handshakes, so the times come from its log messages, which are compared literally. The tests fail if an update changes them.
- A measurement starts at most one handshake, and only if none is in progress. It does so as a retry, because anything else resets the counter after which wireguard-go gives up on a peer. A ping does so as well while a handshake is unanswered, so the measurement then waits for the handshake first, and only pings if it succeeds.
- Releases without this option print their usage and exit with 0, so the mod looks for it in `--help`.

The pinned commit also has upstream fixes that v1.1.3 lacks: connections are closed if the target is down ([#223](https://github.com/windtf/wireproxy/pull/223)), and the Landlock rules for `[TCPClientTunnel]` are right ([#219](https://github.com/windtf/wireproxy/pull/219)).

## Build and test

```bash
./gradlew testWireProxy            # go vet and go test, needs Git and Go 1.21 or newer
./gradlew build -PbundleWireProxy=true
```

`build/wireproxy-source` then holds the patched source. Every build creates it anew, so do not edit it there. `wireproxy/check-incremental-build.sh` checks that files left in `build/` are not bundled.

## Update

1. In a clone of wireproxy, check out the current `wireproxy_commit`, run `git apply --index server-tunnels.patch` and commit. Rebase that commit onto the new upstream commit.
2. Replace the diff in the patch with `git diff --full-index <new commit>`. Keep the header and update its commit hash.
3. Update `wireproxy_commit` and `wireproxy_go_version` in `gradle.properties`, and the versions and licenses in `THIRD_PARTY_NOTICES.txt` (`go version -m` lists the modules of a binary).
4. Run both commands above.

Once an upstream release has `[UDPServerTunnel]`, compare it with the list above. The mod relies on the session limit, and it always writes an `InactivityTimeout`. It starts the bundled binary with `--rtt-stdio`, so that part of the patch has to stay.
