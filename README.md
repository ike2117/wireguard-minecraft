# WireGuard Minecraft

A cross-platform **userspace WireGuard (`wireproxy`) wrapper** for Minecraft servers. It connects a server to a WireGuard mesh or remote proxy without requiring root privileges, kernel modules, or OS-level TUN interfaces, for example on Pterodactyl.

> **Dial-Out Peer, Nothing Exposed by Default:** The server is always the WireGuard peer that dials out. Out of the box, only outbound tunnels are possible, and they listen on loopback only. Remote peers can reach a local port only if you add a `[TCPServerTunnel]` or `[UDPServerTunnel]` section for it, see [Inbound Ports](#inbound-ports). Such a tunnel leads to one numeric loopback address and port, never into your LAN, and requires a narrow `AllowedIPs`. General proxy sections (`[Socks5]`, `[http]`, `[SNI]`), unknown sections, and fixed `[Interface] ListenPort` values are rejected.
>
> **Network-layer note:** WireGuard itself uses an ephemeral local UDP socket to communicate with the configured `[Peer] Endpoint`. If your deployment requires blocking unsolicited inbound UDP packets at the network layer, enforce that via your host or container firewall.

## Architecture

Instead of reimplementing a TCP/IP stack and WireGuard protocol in Java, **WireGuard Minecraft** manages the Go [`wireproxy`](https://github.com/windtf/wireproxy) binary (`wireguard-go` + gVisor userspace netstack) as a supervised child process:

- **Zero privileged operations:** Never invokes `wg-quick`, `ip`, `iptables`, or `/dev/net/tun`. Works inside Pterodactyl, Docker, Kubernetes, and shared Minecraft hosts.
- **Single universal polyglot JAR:** `build/libs/wireguard-minecraft-0.3.1-universal.jar` targets **Java 17 bytecode** (`options.release = 17`, compatible with Java 17/21/25 and MC **1.17–1.21+**) with zero NMS and zero runtime library dependencies.
- **SHA-256 binary extraction & symlink hygiene:** Detects `linux-amd64`, `linux-arm64`, and `windows-amd64`, rejects symbolic links for `<configDir>/bin`, the extracted binary, and the `.sha256` sidecar, verifies SHA-256 against the embedded checksum before extraction and before every watchdog restart, and applies POSIX executable permissions.
- **Immutable `0600` runtime config snapshot:** Every validated session generates a private (`0600` POSIX) `.wireproxy-runtime.conf` snapshot canonically from the validated fields (with any in-directory `WGConfig` inlined; source text is never copied) and re-verifies its SHA-256 before every watchdog launch, so runtime edits to `wireproxy.conf` cannot bypass validation.
- **Daemon watchdog, hardened log redaction & confirmed teardown:** Pipes stdout and stderr asynchronously on daemon threads prefixed with `[WireProxy]`, redacts known configured keys, sensitive key assignments, and `go-ini`/`wireproxy` parse errors that echo config text on a best-effort basis, restarts unexpected exits with exponential backoff (`3s`, `6s`, `15s`, resetting after 60s of stable uptime), and confirms child exit after `destroy()` → 3s grace → `destroyForcibly()` (refusing to report `STOPPED` or spawn overlapping children if termination fails).
- **Threading & Folia compatibility:** Subprocess I/O, binary extraction, watchdog restarts, and lifecycle commands execute off Minecraft's main/region threads. On Paper/Folia, player command replies are dispatched back onto Folia's entity scheduler (or Bukkit's main scheduler on classic Bukkit/Spigot); on Fabric/Forge/NeoForge, Brigadier replies dispatch back to the server executor when resolvable, and otherwise go to the server log only; on Velocity, Adventure `Component` replies are delivered safely via `CommandSource#sendMessage`.
- **Linux Landlock:** `wireproxy` sandboxes itself with Landlock where the kernel supports it. Outbound and inbound tunnels were tested with it on Debian 13 (kernel `6.12`). If a stricter container policy blocks a tunnel on another host, check the `[WireProxy]` logs.

## Use Cases

- **Join a hosted server or Velocity proxy to a private backend mesh.** On Pterodactyl, Docker, Kubernetes, or shared hosts without root or TUN access, give each backend its own `[TCPClientTunnel]` and point the proxy at the loopback address (e.g. `127.0.0.1:25566` in `velocity.toml`).
- **Reach private services without exposing backend IPs.** Connect to a remote database or internal proxy through `[TCPClientTunnel]`, or a UDP service such as a voice chat server through `[UDPProxyTunnel]`.
- **Run the backend of [mc-proxy](https://github.com/ike2117/mc-proxy) without root.** The proxy on a VPS reaches Java, Bedrock (Geyser), voice chat and other mods through [inbound ports](#inbound-ports).
- **Keep tunnels strictly outbound.** Unless you add inbound ports, local software connects to a loopback `[TCPClientTunnel]` / `[UDPProxyTunnel]` listener, which forwards to one fixed target on the remote peer's side. Nothing is exposed to the mesh, and the host gets no general network route into it.

## Supported Platforms & Versions

| Platform | Drop-in Folder | Target Versions | Config Location |
| --- | --- | --- | --- |
| Fabric / Quilt | `mods/` | MC 1.18–1.21+ (Java 17+) | `config/wireguard-minecraft/wireproxy.conf` |
| Forge | `mods/` | MC 1.18.2–1.21+ (Java 17+) | `config/wireguard-minecraft/wireproxy.conf` |
| NeoForge | `mods/` | MC 1.20.2–1.21+ (Java 17+) | `config/wireguard-minecraft/wireproxy.conf` |
| Bukkit / Spigot / Paper / Purpur / Folia | `plugins/` | MC 1.17–1.21+ (Java 17+) | `plugins/WireGuardMinecraft/wireproxy.conf` |
| Velocity | `plugins/` | Velocity 3.1.0+ (plugin requires Java 17+, subject to the proxy's own Java requirements) | `plugins/wireguard_minecraft/wireproxy.conf` |

Platform descriptors coexisting in the universal JAR:
- `fabric.mod.json` (`environment: "server"`, `fabricloader >= 0.14.0`, `java >= 17`)
- `META-INF/mods.toml` (`loaderVersion = [1,)`, `displayTest = IGNORE_ALL_VERSION`)
- `META-INF/neoforge.mods.toml` (`loaderVersion = [1,)`)
- `plugin.yml` (`api-version: '1.17'`, `folia-supported: true`)
- `velocity-plugin.json` (`id: "wireguard_minecraft"`)

On Forge and NeoForge, physical-side detection fails closed: the mod stays disabled if `FMLEnvironment` does not explicitly confirm `DEDICATED_SERVER` or if lifecycle hooks cannot be registered.

## Configuration (`wireproxy.conf`)

On first boot, an outbound-only default `wireproxy.conf` and a [key pair](#keys) are generated in the platform config directory. If placeholder keys, missing/example endpoints, disallowed sections, or non-loopback binds are detected, the wrapper logs a clear warning and **halts tunnel startup gracefully without crashing the server**.

### Keys

You do not need `wireguard-tools`. If no private key is configured, the mod generates a key pair on the first start:

1. Start the server once. The tunnel halts, because it does not know the proxy yet.
2. Copy the public key to the proxy, as `PublicKey` of the `[Peer]` for this server. You find it in the log, in `/wireguard status`, in `wireguard.pub`, and as a comment below `[Interface]` in `wireproxy.conf`.
3. Enter the `PublicKey` of the proxy and its `Endpoint` under `[Peer]` in `wireproxy.conf`, and run `/wireguard reload`.

The private key is stored in `wireguard.key` next to `wireproxy.conf`, readable only by the server's user (`0600`). It is a file of its own so that the mod never has to write a secret into a file you edit, and so that the key survives if you replace `wireproxy.conf`. **Back it up, and never share it.** The mod does not print it.

- **Your own key always wins.** A key is only generated if `PrivateKey` is missing, empty, or still the `REPLACE_WITH_YOUR_PRIVATE_KEY` of older default files. A key in `wireproxy.conf`, in the `WGConfig` file, in `WG_PRIVATE_KEY`, or behind a `$VAR` is used as it is. If it is invalid, or the variable is not set, the tunnel halts. An empty `WG_PRIVATE_KEY` counts as not set, but any other value counts as a key, even a placeholder.
- **A key is never replaced silently.** `wireguard.pub` records the public key used last; a config that is rejected does not change this record. If the private key is lost, damaged, or no longer matches this record, or if `wireguard.pub` is empty or contains something else, the tunnel halts and the log explains how to continue. To get a new key on purpose, delete both `wireguard.key` and `wireguard.pub`, and give the new public key to the proxy. Deleting the whole directory therefore also gives you a new key.
- **Import:** save the output of `wg genkey` as `wireguard.key`, and delete `wireguard.pub` if it belongs to another key.
- **The comment** `# Your public key (give this to the proxy): ...` is the only thing the mod ever changes in an existing `wireproxy.conf`. It is brought up to date at every start and reload, and shows `(unknown)` if there is no usable key. The mod adds it only for a generated key. If the config has syntax errors, is write-protected, or is edited at the same moment, the file is left alone.
- Generating a key needs X25519, which every full Java 17 runtime has. On a stripped-down runtime without it, set `PrivateKey` yourself.

### Sections

Allowed sections: `[Interface]`, `[Peer]`, `[TCPClientTunnel]`, `[UDPProxyTunnel]`, `[TCPServerTunnel]`, and `[UDPServerTunnel]`. All but `[Interface]` may be repeated. For the four tunnel sections, see [Tunnel Types](#tunnel-types).
- `[Interface]` accepts `PrivateKey`, `Address`, `DNS`, and `MTU` (`576–65535`). `ListenPort` (WireGuard always uses an ephemeral UDP port) and shell hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`) are rejected.
- `[Peer]` accepts `PublicKey`, `PresharedKey`, `Endpoint` (required; `hostname:port`, `IPv4:port`, or `[IPv6]:port`), `AllowedIPs`, and `PersistentKeepalive` (`0–65535`).
- `[TCPClientTunnel]` and `[UDPProxyTunnel]` require a **numeric loopback** `BindAddress` (`127.0.0.0/8` or `[::1]`, port `1–65535`) and a **numeric** `Target` (`IPv4:port` or `[IPv6]:port`). `[UDPProxyTunnel]` also accepts `InactivityTimeout` in seconds, see [Outbound Tunnels](#outbound-tunnels).
- `[TCPServerTunnel]` and `[UDPServerTunnel]` open a port to remote peers, see [Inbound Ports](#inbound-ports).
- Optional top-level `WGConfig` must be a non-symlink relative path strictly inside `<configDir>` containing only `[Interface]` and `[Peer]` sections; its contents are validated and inlined into the private runtime snapshot. It cannot be nested or combined with `[Interface]`/`[Peer]` sections in `wireproxy.conf`, and cannot be a file that the mod writes itself, such as `wireguard.pub`.
- Syntax is deliberately stricter than `wireproxy`'s own parser. Unknown directives, repeated directives within a section (use one comma-separated list), quoted directive names, non-ASCII characters outside comments, line continuations, inline `#`/`;` comments directly after a value without a preceding space or tab, and numbers or IPv4 octets with leading zeros are rejected. Section headers are the exception for comments: `[Interface]#comment` and `[Interface] ;comment` are both accepted. Errors name the line, never its content.
- `$VAR` references are only expanded in `PrivateKey` and `PublicKey`; use the `WG_*` variables below for other fields.

```ini
[Interface]
# No PrivateKey: the mod generates one, see "Keys" above
Address = 10.10.0.2/32
MTU = 1420

[Peer]
PublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY
# PresharedKey = OPTIONAL_PRESHARED_KEY
Endpoint = wg.example.com:51820
AllowedIPs = 10.10.0.1/32
PersistentKeepalive = 25

# Optional: Outbound TCP client tunnel (numeric loopback bind only -> remote WireGuard peer)
# [TCPClientTunnel]
# BindAddress = 127.0.0.1:25566
# Target = 10.10.0.1:25565

# Optional: Outbound UDP proxy tunnel (numeric loopback bind only -> remote WireGuard peer)
# [UDPProxyTunnel]
# BindAddress = 127.0.0.1:24454
# Target = 10.10.0.1:24454
# InactivityTimeout = 60
```

### Tunnel Types

Client tunnels let software on this host reach a service on the remote side. Server tunnels let the remote side reach a service on this host. **`[UDPProxyTunnel]` is the UDP counterpart of `[TCPClientTunnel]`, despite its name.** It has nothing to do with mc-proxy or the PROXY protocol.

| | `[TCPClientTunnel]` | `[UDPProxyTunnel]` | `[TCPServerTunnel]` | `[UDPServerTunnel]` |
| --- | --- | --- | --- | --- |
| Direction | outbound: this host → remote | outbound: this host → remote | inbound: remote → this host | inbound: remote → this host |
| Protocol | TCP | UDP | TCP | UDP |
| Listens on | `BindAddress`, loopback on this host | `BindAddress`, loopback on this host | `ListenPort`, inside the tunnel only | `ListenPort`, inside the tunnel only |
| Forwards to | `Target`, an address on the remote side | `Target`, an address on the remote side | `Target`, loopback on this host | `Target`, loopback on this host |
| Required keys | `BindAddress`, `Target` | `BindAddress`, `Target` | `ListenPort`, `Target` | `ListenPort`, `Target` |
| Optional keys | none | `InactivityTimeout` (default: never) | none | `InactivityTimeout` (default: `60`) |
| Limit per section | no fixed limit | no fixed limit | 1024 connections | 1024 sessions |

### Outbound Tunnels

Local software connects to `BindAddress` as if the remote service ran on this host. In the commented examples above, `127.0.0.1:25566` leads to TCP port `25565` of the peer `10.10.0.1`, and `127.0.0.1:24454` leads to its UDP port `24454`. `Target` must be covered by the `AllowedIPs` of a `[Peer]`.

UDP has no connections, so `[UDPProxyTunnel]` keeps one session per local IP and port, and sends replies back through it. `InactivityTimeout` decides when an idle session ends:

- **Omitted or `0`:** idle sessions never end, only on a connection error or when the tunnel stops. Every new local port then uses up more memory, so set a value such as `60` for software that changes ports often.
- **Above `0`:** a session ends after this many seconds without any datagram. This is checked every 10 seconds, so it can take up to 10 seconds longer. The next local datagram opens a new session.
- **Traffic in either direction keeps a session alive.** This differs from `[UDPServerTunnel]`, where only datagrams from the remote side count, the default is `60`, and the timeout cannot be turned off (see [Inbound Ports](#inbound-ports)).

### Inbound Ports

Each of these sections lets remote peers reach one local port. Add as many as you need, with any port. Nothing is specific to Java, Bedrock or voice chat, so **a mod that needs its own TCP or UDP port just gets one more section**:

```ini
[TCPServerTunnel]
ListenPort = 8100
Target = 127.0.0.1:8100

[UDPServerTunnel]
ListenPort = 30000
Target = 127.0.0.1:30000
InactivityTimeout = 60
```

- `ListenPort` (`1–65535`) is the port on every address in `[Interface] Address`. It is open inside the tunnel only, not on the host. Two sections of the same type cannot share a port, but a TCP and a UDP section can.
- `Target` must be numeric loopback (`127.0.0.0/8` or `[::1]`), and not the `BindAddress` of a client tunnel.
- `InactivityTimeout` (UDP only, `1–86400` seconds, default `60`) ends the session of a remote address that has stopped sending. It cannot be turned off. Only datagrams from the remote side count, not replies, so that a local service cannot hold sessions open forever. A client that only receives for longer than this loses its session, and gets nothing more until it sends again. Such clients have to send something regularly.
- `[Interface] Address` is required, and so is `AllowedIPs` in every `[Peer]`. It is the only filter for who can use the ports, so set it to the single address of the proxy, such as `10.10.0.1/32`. Prefixes shorter than `/8` (IPv4) or `/32` (IPv6) are rejected, and anything wider than one address is logged as a warning.
- The log lists all open ports at every start. It warns if a TCP target is a common administration port, such as RCON (`25575`) or SSH.
- `WG_BIND_ADDRESS` and `WG_TARGET` apply to outbound tunnels only. Inbound ports can only be opened in the config file.

**Limits.** Each `[TCPServerTunnel]` can have 1024 connections, and each `[UDPServerTunnel]` can have 1024 sessions (one per remote IP and port). Every section has its own limit, shared by all addresses in `[Interface] Address`, so a new one takes nothing away from the others. At the limit, new connections and sessions are refused with a warning, and existing ones keep working. A session of a player who left still counts until `InactivityTimeout` is over. The limits are fixed in the bundled binary. Every UDP session needs a socket and up to 64 KiB of memory, which counts toward the limits of your container.

**Local services see `127.0.0.1`, not the tunnel address.** Wherever a service asks for the address of a trusted proxy, enter `127.0.0.1` instead of `10.10.0.1`. Without PROXY protocol, all players share this address, so never ban it or limit connections per IP.

> **Trusting `127.0.0.1` is only safe if nobody else can connect from there.** In a container with its own network, as with Pterodactyl, that is normally the case. On a shared host, or in a container with host networking, every local user can send forged PROXY protocol headers.

**Inbound UDP needs the bundled binary.** wireproxy v1.1.3 and older silently ignore `[UDPServerTunnel]`. If `WIREPROXY_BIN` points to such a binary, the tunnel does not start, and the log tells why. Release JARs contain a [patched wireproxy](wireproxy/README.md) that supports it. The limits above apply to this binary only.

### Backend for mc-proxy

[mc-proxy](https://github.com/ike2117/mc-proxy) runs on a VPS and connects to this server through WireGuard. Follow its [deployment guide](https://github.com/ike2117/mc-proxy/blob/main/docs/DEPLOYMENT.md), but use this instead of `wg-quick` on the backend. The config of mc-proxy and of WireGuard on the VPS stays as described there.

Skip the key generation of the guide for the backend: start the server once, and use the public key from the log or `wireproxy.conf` as the backend's `PublicKey` on the VPS (see [Keys](#keys)). If you already have a backend key, set it as `PrivateKey` below `[Interface]`.

```ini
[Interface]
Address = 10.10.0.2/32
MTU = 1420

[Peer]
PublicKey = <PROXY_PUBLIC_KEY>
Endpoint = <PROXY_PUBLIC_HOST>:51820
AllowedIPs = 10.10.0.1/32
PersistentKeepalive = 25

# Java
[TCPServerTunnel]
ListenPort = 25566
Target = 127.0.0.1:25566

# Bedrock through Geyser needs TCP (signaling) and UDP (game)
[TCPServerTunnel]
ListenPort = 19132
Target = 127.0.0.1:19132

[UDPServerTunnel]
ListenPort = 19132
Target = 127.0.0.1:19132

# Simple Voice Chat
[UDPServerTunnel]
ListenPort = 24454
Target = 127.0.0.1:24454
```

Leave out what you do not use. Keep `InactivityTimeout` above `udp_session_timeout_secs` of mc-proxy (30 by default). This side can still end a session first: mc-proxy also counts replies from the backend as activity, while this side counts only what comes from the player (see [Inbound Ports](#inbound-ports)). A player who only receives must therefore send something at least once per `InactivityTimeout`.

These settings differ from the mc-proxy guide, because connections arrive from `127.0.0.1`:

| Software | Setting |
| --- | --- |
| Paper, Fabric, Forge, NeoForge | `server-ip=127.0.0.1` and `server-port=25566` in `server.properties`, so that nobody can go around the proxy |
| Paper | `proxies.proxy-protocol: true` in `config/paper-global.yml`, as in the guide |
| Velocity | `bind = "127.0.0.1:25566"` and `haproxy-protocol = true` in `velocity.toml` |
| Mods that accept PROXY protocol | trust `127.0.0.1` |
| Geyser | `127.0.0.1` in both `haproxy-protocol-whitelisted-ips` and `webrtc-proxy-protocol-relays`. Leave `bedrock.address` at `0.0.0.0`, because Geyser [does not support NetherNet on a loopback address](https://geysermc.org/wiki/geyser/nethernet-https/) |
| Simple Voice Chat | `port=24454` and `bind_address=127.0.0.1` in `voicechat-server.properties`. If `bind_address` is empty, it listens on all addresses even with `server-ip=127.0.0.1` |

Do not make port 19132 or any other of these ports reachable from outside, for example as a Pterodactyl allocation. Anyone could then go around the proxy.

For another mod, add a section here and a route in mc-proxy: `[[udp_routes]]` for UDP. For TCP, mc-proxy only has routes for Java (`[routes]`) and NetherNet signaling (`[[signaling_routes]]`), so other TCP ports work only for programs that connect from the VPS itself.

The tunnels were tested with two local WireGuard peers, but not yet with a real mc-proxy, Geyser or voice chat.

### Environment Variable Overrides (Docker / Pterodactyl)

Any of the following environment variables override the corresponding values in `wireproxy.conf`. Every validated run writes a temporary `.wireproxy-runtime.conf` with restrictive `0600` (`rw-------`) POSIX permissions and removes it on clean shutdown. Configured keys and sensitive key assignments are redacted on a best-effort basis before child output reaches logs.

| Environment Variable | Target Section / Option |
| --- | --- |
| `WG_PRIVATE_KEY` | `[Interface]` `PrivateKey` (turns off [key generation](#keys)) |
| `WG_ADDRESS` | `[Interface]` `Address` |
| `WG_MTU` | `[Interface]` `MTU` (`576–65535`) |
| `WG_PEER_PUBLIC_KEY` | `[Peer]` `PublicKey` |
| `WG_PRESHARED_KEY` | `[Peer]` `PresharedKey` |
| `WG_ENDPOINT` | `[Peer]` `Endpoint` |
| `WG_KEEPALIVE` | `[Peer]` `PersistentKeepalive` (`0–65535`) |
| `WG_BIND_ADDRESS` | First existing client tunnel `BindAddress` (or creates a validated loopback `[TCPClientTunnel]` when paired with `WG_TARGET`); must be numeric loopback (`127.0.0.0/8` or `[::1]`) |
| `WG_TARGET` | First existing client tunnel `Target` (numeric `IP:port`) |
| `WIREPROXY_BIN` | Optional path to a pre-installed executable `wireproxy` binary (must be a regular file, not a symbolic link, with the POSIX executable bit; see [trust boundary](#filesystem-trust-boundary)) |
| `WG_DEBUG` | `true` or `1` shows the debug output of `wireproxy`, see [Logs and Troubleshooting](#logs-and-troubleshooting) |

### Logs and Troubleshooting

Lines from `wireproxy` start with `[WireProxy]`. Its errors and startup messages are always logged, but its `DEBUG:` lines are hidden, because there are several per minute. Whether the tunnel works is still visible: the log says once when a WireGuard handshake with a peer completes, and warns once when handshakes start to fail.

To see everything while looking for a problem, set the environment variable `WG_DEBUG=true` and restart the server. This helps if the tunnel connects but no data arrives: packets from an address that `AllowedIPs` does not cover, for example, are only reported as `DEBUG:` lines (`disallowed source address`). Keys are redacted there as well.

## Admin & Console Commands

Available to **server console** and **OPs** (`wireguard.admin` on Bukkit/Spigot/Paper/Folia and Velocity; OP level `>= 2` / MC 1.21.11+ `COMMANDS_GAMEMASTER` via reflective Brigadier on Fabric with Fabric API, Forge, and NeoForge). On Brigadier platforms and Velocity, existing `/wireguard` or `/wg` commands owned by other mods/plugins (such as WorldGuard) are skipped rather than overwritten/merged (best-effort on Velocity, see below), and authorization is rechecked inside every execution callback. Where `PermissionProviderCheck` is available under its Mojang name (mandatory as of MC 26.4.1), it is used as the Brigadier requirement; if it cannot be built, the commands are not registered.

On Velocity, there is no OP concept: players need `wireguard.admin` from a permissions plugin such as LuckPerms installed **on the proxy**. The conflict check only sees commands already registered on the proxy and is best-effort: Velocity has no atomic register-if-absent operation, so a plugin registering the same alias at the same time or later can still conflict.

Proxy commands take precedence over backend ones. For players holding `wireguard.admin` on the proxy, `/wireguard` and `/wg` therefore control the proxy's tunnel instead of reaching a backend plugin (such as WorldGuard's `/wg`, or this plugin on a backend). Use the backend console there, or an alias the proxy does not claim (such as `/worldguard`).

For players without the permission, `/wireguard` and `/wg` are still forwarded to the backend when executed. Tab completion is different: Velocity builds from before [May 2024](https://github.com/PaperMC/Velocity/commit/42d42883341c240b4ecf059707429c8aaa8d17cf) can consume completion requests for any alias registered on the proxy regardless of permission, so these players may lose backend argument completion for `/wg`.

- `/wireguard status` (alias `/wg status`) — state, PID, uptime, the public key of this server, and, if there are any, restarts, the last exit code and the reason of a failure (never private or preshared keys). If `wireproxy` is running, it also **checks whether every peer replies through the tunnel**, like `/wireguard rtt` does: `Tunnel: connected`, or `Tunnel: peer is not replying` after about 10 seconds. Like there, a result of the last 5 seconds is reused. Over RCON, a response cannot be extended later, so it may end with `Any further replies go to the server log`. Running the command again within 5 seconds of a result there shows it. It no longer shows paths: the log names the binary at every start, and the config is listed under [Supported Platforms & Versions](#supported-platforms--versions).
- `/wireguard start` — start `wireproxy` if stopped/unconfigured (gracefully validates config).
- `/wireguard stop` — cleanly stop `wireproxy` without triggering watchdog auto-restart.
- `/wireguard restart` — cleanly stop and restart `wireproxy`.
- `/wireguard reload` — re-read `wireproxy.conf` + environment overrides, re-validate all rules, and restart or halt gracefully.

- `/wireguard rtt` — measure the round-trip time through the tunnel, see [below](#round-trip-time-rtt).

## Round-Trip Time (`/rtt`)

**Every player can run `/rtt`** to see their own round-trip time, and nothing else: no addresses, proxies or anything about WireGuard. `/rtt` is not registered if another mod or plugin already has a command of that name (on Bukkit, it is still available as `/wireguardminecraft:rtt`).

| Who | Sees | Bukkit, Velocity | Fabric, Forge, NeoForge |
| --- | --- | --- | --- |
| Everyone | `/rtt`: their own RTT | `wireguard.rtt`, granted unless you deny it | always |
| OPs | `/rtt <player>`: the RTT of others, with tab completion | `wireguard.rtt.others` | OP level `>= 2` |
| OPs | `/rtt` also shows the RTT of the WireGuard tunnel | `wireguard.rtt.details` | OP level `>= 2` |

The console may do everything, and `wireguard.admin` includes all three permissions. On Velocity, which has no OPs, the last two have to be granted. To let everyone check other players, grant `wireguard.rtt.others` to your default group. On Bukkit, vanished players count as offline for players who cannot see them. The other platforms have no such concept, so there the command also finds them.

On Fabric, Forge and NeoForge, functions and `/execute as` can run `/rtt` as a player with more permissions than that player has. It then shows only what the player may see, and nothing at all from functions whose output Minecraft suppresses.

On Bukkit, the name of this plugin is not a secret: command completion hides `/wireguardminecraft:rtt` from players without `wireguard.admin`, but Bukkit's own `/plugins` and `/help` list plugins for everyone unless you deny `bukkit.command.plugins` and `bukkit.command.help`.

### What the Player RTT Covers

It is the ping that the server measures anyway with Minecraft's keep-alives, so running the command causes no traffic. It includes some delay of the client and the server, and is higher than a network ping.

- **Minecraft servers** send a keep-alive every 15 seconds and show an average that changes by a quarter each time. It starts at 0, so **it is too low for the first minute or so after joining**.
- **Behind mc-proxy, Velocity, BungeeCord or a plain TCP relay,** a backend measures the whole way to the player, including the tunnel: all of them pass keep-alives on.
- **On Velocity,** the RTT covers only the way between player and proxy. The way to the backend is missing; if it goes through this tunnel, the tunnel RTT shows that part. If the mod is on both the proxy and the backend, the proxy answers `/rtt`. Deny `wireguard.rtt` and do not grant `wireguard.admin` on the proxy for players who should reach the backend's command.
- **Bedrock players behind Geyser:** Geyser answers keep-alives itself by default, so the server would see about 0 ms. If Geyser runs in the same server, `/rtt` asks Geyser for the real value. If it runs elsewhere, set `forward-player-ping: true` in its config.

### Tunnel RTT

`/wireguard rtt`, and `/rtt` for those who may see details, measure the way to every `[Peer]`. This works for any remote side, with inbound or outbound tunnels, TCP or UDP:

1. **Ping inside the tunnel,** if an address of the peer is known: a single address in its `AllowedIPs` (such as `10.10.0.1/32`), or else the `Target` of an outbound tunnel. The reply names the address. It can belong to another host behind the peer, and the result then includes the way from the peer to that host.
2. **WireGuard handshake,** if there is no such address or it does not answer pings. Every WireGuard peer has to answer handshakes, whatever its firewall does inside the tunnel. It includes the computing time of both sides, so it reads higher than a ping, by several milliseconds on a busy machine. WireGuard allows a handshake every 5 seconds, so this can take a few seconds or show a result that is a few seconds old.

Results are reused for 5 seconds. Connecting to the `BindAddress` of a tunnel would not tell anything, because `wireproxy` accepts local connections before it contacts the peer. Nothing listens for these requests: the mod asks over the stdin of `wireproxy`, so other users of the host cannot.

With a `WIREPROXY_BIN` that lacks `--rtt-stdio`, such as an upstream release, the tunnel works as usual, but only an estimate from the last handshake that this side started is shown, marked with `~` and `(est.)`, and `/wireguard status` says `no live check` and when that handshake was. It can be some minutes old, and it is the time between two log lines: if the server pauses at that moment, for example for garbage collection, the number can be far too high or close to 0.

## Project Structure

```text
wireguard-minecraft/
├── core/        # Binary extraction, config/env manager, subprocess watchdog, shared command handler
├── fabric/      # Fabric & Quilt DedicatedServerModInitializer adapter
├── forge/       # Forge @Mod reflection-safe adapter (MC 1.18.2–1.21+)
├── neoforge/    # NeoForge @Mod reflection-safe adapter (MC 1.20.2–1.21+)
├── bukkit/      # Unified Bukkit/Spigot/Paper/Purpur/Folia JavaPlugin adapter
├── velocity/    # Velocity 3.1.0+ proxy adapter (velocity-plugin.json)
└── wireproxy/   # Patch for the bundled wireproxy, with its origin and how to update it
```

## Build & Release Packaging

### Fast Offline Build & Test (Default)
```bash
./gradlew build
```
Produces `build/libs/wireguard-minecraft-0.3.1-universal.jar` without a `wireproxy` binary, and needs neither Go nor Git (ideal for local dev & CI, or when using `WIREPROXY_BIN`).

### Release Build with Bundled `wireproxy` Binaries
```bash
./gradlew build -PbundleWireProxy=true
```
This needs Git, Go 1.21 or newer, and network access. Go downloads the exact toolchain version that is pinned in `gradle.properties` if you have another one, and checks it against Go's checksum database.

The `buildWireProxyBinaries` task fetches the pinned `wireproxy` commit, which Git verifies by its hash, and applies [`wireproxy/server-tunnels.patch`](wireproxy/README.md). It then builds `linux-amd64`, `linux-arm64` and `windows-amd64` with `CGO_ENABLED=0` and dependencies verified by `go.sum`, and stages `/bin/<os>-<arch>/wireproxy(.exe)` + `.sha256` sidecars into the universal JAR. `:verifyUniversalJar` verifies every descriptor, every bundled binary's SHA-256 against its packaged sidecar and that it contains the patch, zero stub leakage, and Java 17 classfile version (`<= 61`).

`./gradlew testWireProxy` runs the Go tests of the patched `wireproxy`.

## Security Note

Never commit WireGuard private keys, preshared keys, or live configs (`*.conf`, `*.key`, `*.psk` are gitignored).

### Filesystem Trust Boundary

The wrapper trusts the OS user that runs the Minecraft server, and everything that user (including any other plugin or mod in the same JVM) can write. The checks below catch mistakes and links planted by *other* users, not a hostile process running as the same user:

- `wireproxy.conf`, a referenced `WGConfig`, `wireguard.key`, `wireguard.pub`, the runtime snapshot, and the extracted binary must not be symbolic links. Config files are also opened with no-follow semantics, so a link swapped in after the check is refused. Snapshots are written to a new `0600` file and moved into place, never written through an existing path.
- No-follow only covers the last path component. The config directory and its parents may be symbolic links, and must not be writable by untrusted users.
- The snapshot and binary are verified right before each launch, but `wireproxy` is started by path. A process with the same user's privileges could still replace a file between verification and launch.
- `WIREPROXY_BIN` is trusted as configured: it is **not** checksum-verified. The path itself must not be a symbolic link (set it to the output of `readlink -f`, e.g. for Homebrew or Nix installs); symbolic links in parent directories are followed.

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

Licenses of the third-party components bundled in release JARs are in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Regenerate it when a bundled dependency or the Go toolchain changes.
