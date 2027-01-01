# WireGuard Minecraft

A cross-platform **client-only userspace WireGuard (`wireproxy`) wrapper** for Minecraft servers, designed for **outbound connections to a WireGuard mesh or remote proxy** without requiring root privileges, kernel modules, or OS-level TUN interfaces.

> **Strict Client-Only Policy:** This plugin/mod does **not** accept inbound external TCP/UDP tunnel connections. All inbound/server/proxy sections (`[TCPServerTunnel]`, `[UDPServerTunnel]`, `[Socks5]`, `[http]`, `[SNI]`), unknown sections, fixed `[Interface] ListenPort` values, and non-loopback `BindAddress` values are rejected.
>
> **Network-layer note:** WireGuard itself uses an ephemeral local UDP socket to communicate with the configured `[Peer] Endpoint`. If your deployment requires blocking unsolicited inbound UDP packets at the network layer, enforce that via your host or container firewall.

## Architecture

Instead of reimplementing a TCP/IP stack and WireGuard protocol in Java, **WireGuard Minecraft** manages the Go [`wireproxy`](https://github.com/windtf/wireproxy) binary (`wireguard-go` + gVisor userspace netstack) as a supervised child process:

- **Zero privileged operations:** Never invokes `wg-quick`, `ip`, `iptables`, or `/dev/net/tun`. Works inside Pterodactyl, Docker, Kubernetes, and shared Minecraft hosts.
- **Single universal polyglot JAR:** `build/libs/wireguard-minecraft-0.2.2-universal.jar` targets **Java 17 bytecode** (`options.release = 17`, compatible with Java 17/21/25 and MC **1.17–1.21+**) with zero NMS and zero runtime library dependencies.
- **SHA-256 binary extraction & symlink hygiene:** Detects `linux-amd64`, `linux-arm64`, and `windows-amd64`, rejects symbolic links for `<configDir>/bin`, the extracted binary, and the `.sha256` sidecar, verifies SHA-256 against the embedded checksum before extraction and before every watchdog restart, and applies POSIX executable permissions.
- **Immutable `0600` runtime config snapshot:** Every validated session generates a private (`0600` POSIX) `.wireproxy-runtime.conf` snapshot canonically from the validated fields (with any in-directory `WGConfig` inlined; source text is never copied) and re-verifies its SHA-256 before every watchdog launch, so runtime edits to `wireproxy.conf` cannot bypass client-only validation.
- **Daemon watchdog, hardened log redaction & confirmed teardown:** Pipes stdout and stderr asynchronously on daemon threads prefixed with `[WireProxy]`, redacts known configured keys, sensitive key assignments, and `go-ini`/`wireproxy` parse errors that echo config text on a best-effort basis, restarts unexpected exits with exponential backoff (`3s`, `6s`, `15s`, resetting after 60s of stable uptime), and confirms child exit after `destroy()` → 3s grace → `destroyForcibly()` (refusing to report `STOPPED` or spawn overlapping children if termination fails).
- **Threading & Folia compatibility:** Subprocess I/O, binary extraction, watchdog restarts, and lifecycle commands execute off Minecraft's main/region threads. On Paper/Folia, player command replies are dispatched back onto Folia's entity scheduler (or Bukkit's main scheduler on classic Bukkit/Spigot); on Fabric/Forge/NeoForge, Brigadier replies dispatch back to the server executor when resolvable, and otherwise go to the server log only; on Velocity, Adventure `Component` replies are delivered safely via `CommandSource#sendMessage`.
- **Linux Landlock smoke test (`wireproxy v1.1.3`):** Verified on Linux kernel `6.12.122+deb13-amd64` with the `landlock` LSM active — both credentials-only configs and loopback `[TCPClientTunnel]` (`127.0.0.1`) / `[UDPProxyTunnel]` (`127.0.0.1`) bound and listened cleanly with zero Landlock errors. Note that `wireproxy` applies Linux Landlock sandboxing when supported; if a stricter container seccomp/Landlock policy blocks `ListenTCP` on another host, check `[WireProxy]` logs.

## Use Cases

- **Join a hosted server or Velocity proxy to a private backend mesh.** On Pterodactyl, Docker, Kubernetes, or shared hosts without root or TUN access, give each backend its own `[TCPClientTunnel]` and point the proxy at the loopback address (e.g. `127.0.0.1:25566` in `velocity.toml`).
- **Reach private services without exposing backend IPs.** Connect to a remote database or internal proxy through `[TCPClientTunnel]`, or a UDP service such as a voice chat server through `[UDPProxyTunnel]`.
- **Keep tunnels strictly outbound.** Local software connects to a loopback `[TCPClientTunnel]` / `[UDPProxyTunnel]` listener, which forwards to one fixed target on the remote peer's side. Nothing is exposed to the mesh, and the host gets no general network route into it.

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

On first boot, a client-only default `wireproxy.conf` is generated in the platform config directory. If placeholder keys, missing/example endpoints, disallowed sections, or non-loopback binds are detected, the wrapper logs a clear warning and **halts tunnel startup gracefully without crashing the server**.

Allowed sections: `[Interface]`, `[Peer]`, `[TCPClientTunnel]`, and `[UDPProxyTunnel]`.
- `[Interface]` accepts `PrivateKey`, `Address`, `DNS`, and `MTU` (`576–65535`). `ListenPort` (client-only uses an ephemeral UDP port) and shell hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`) are rejected.
- `[Peer]` accepts `PublicKey`, `PresharedKey`, `Endpoint` (required; `hostname:port`, `IPv4:port`, or `[IPv6]:port`), `AllowedIPs`, and `PersistentKeepalive` (`0–65535`).
- `[TCPClientTunnel]` and `[UDPProxyTunnel]` require a **numeric loopback** `BindAddress` (`127.0.0.0/8` or `[::1]`, port `1–65535`) and a **numeric** `Target` (`IPv4:port` or `[IPv6]:port`). `[UDPProxyTunnel]` also accepts `InactivityTimeout` (seconds).
- Optional top-level `WGConfig` must be a non-symlink relative path strictly inside `<configDir>` containing only `[Interface]` and `[Peer]` sections; its contents are validated and inlined into the private runtime snapshot. It cannot be nested or combined with `[Interface]`/`[Peer]` sections in `wireproxy.conf`.
- Syntax is deliberately stricter than `wireproxy`'s own parser. Unknown directives, repeated directives within a section (use one comma-separated list), quoted directive names, non-ASCII characters outside comments, line continuations, inline `#`/`;` comments directly after a value without a preceding space or tab, and numbers or IPv4 octets with leading zeros are rejected. Section headers are the exception for comments: `[Interface]#comment` and `[Interface] ;comment` are both accepted. Errors name the line, never its content.
- `$VAR` references are only expanded in `PrivateKey` and `PublicKey`; use the `WG_*` variables below for other fields.

```ini
[Interface]
PrivateKey = REPLACE_WITH_YOUR_PRIVATE_KEY
Address = 10.66.66.2/32
# MTU = 1420

[Peer]
PublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY
# PresharedKey = OPTIONAL_PRESHARED_KEY
Endpoint = wg.example.com:51820
AllowedIPs = 10.66.66.0/24
PersistentKeepalive = 25

# Optional: Outbound TCP client tunnel (numeric loopback bind only -> remote WireGuard peer)
# [TCPClientTunnel]
# BindAddress = 127.0.0.1:25566
# Target = 10.66.66.1:25565

# Optional: Outbound UDP proxy tunnel (numeric loopback bind only -> remote WireGuard peer)
# [UDPProxyTunnel]
# BindAddress = 127.0.0.1:24454
# Target = 10.66.66.1:24454
# InactivityTimeout = 60
```

### Environment Variable Overrides (Docker / Pterodactyl)

Any of the following environment variables override the corresponding values in `wireproxy.conf`. Every validated run writes a temporary `.wireproxy-runtime.conf` with restrictive `0600` (`rw-------`) POSIX permissions and removes it on clean shutdown. Configured keys and sensitive key assignments are redacted on a best-effort basis before child output reaches logs.

| Environment Variable | Target Section / Option |
| --- | --- |
| `WG_PRIVATE_KEY` | `[Interface]` `PrivateKey` |
| `WG_ADDRESS` | `[Interface]` `Address` |
| `WG_MTU` | `[Interface]` `MTU` (`576–65535`) |
| `WG_PEER_PUBLIC_KEY` | `[Peer]` `PublicKey` |
| `WG_PRESHARED_KEY` | `[Peer]` `PresharedKey` |
| `WG_ENDPOINT` | `[Peer]` `Endpoint` |
| `WG_KEEPALIVE` | `[Peer]` `PersistentKeepalive` (`0–65535`) |
| `WG_BIND_ADDRESS` | First existing client tunnel `BindAddress` (or creates a validated loopback `[TCPClientTunnel]` when paired with `WG_TARGET`); must be numeric loopback (`127.0.0.0/8` or `[::1]`) |
| `WG_TARGET` | First existing client tunnel `Target` (numeric `IP:port`) |
| `WIREPROXY_BIN` | Optional path to a pre-installed executable `wireproxy` binary (must be a regular file, not a symbolic link, with the POSIX executable bit; see [trust boundary](#filesystem-trust-boundary)) |

## Admin & Console Commands

Available to **server console** and **OPs** (`wireguard.admin` on Bukkit/Spigot/Paper/Folia and Velocity; OP level `>= 2` / MC 1.21.11+ `COMMANDS_GAMEMASTER` via reflective Brigadier on Fabric with Fabric API, Forge, and NeoForge). On Brigadier platforms and Velocity, existing `/wireguard` or `/wg` commands owned by other mods/plugins (such as WorldGuard) are skipped rather than overwritten/merged (best-effort on Velocity, see below), and authorization is rechecked inside every execution callback. Where `PermissionProviderCheck` is available under its Mojang name (mandatory as of MC 26.4.1), it is used as the Brigadier requirement; if it cannot be built, the commands are not registered.

On Velocity, there is no OP concept: players need `wireguard.admin` from a permissions plugin such as LuckPerms installed **on the proxy**. The conflict check only sees commands already registered on the proxy and is best-effort: Velocity has no atomic register-if-absent operation, so a plugin registering the same alias at the same time or later can still conflict.

Proxy commands take precedence over backend ones. For players holding `wireguard.admin` on the proxy, `/wireguard` and `/wg` therefore control the proxy's tunnel instead of reaching a backend plugin (such as WorldGuard's `/wg`, or this plugin on a backend). Use the backend console there, or an alias the proxy does not claim (such as `/worldguard`).

For players without the permission, `/wireguard` and `/wg` are still forwarded to the backend when executed. Tab completion is different: Velocity builds from before [May 2024](https://github.com/PaperMC/Velocity/commit/42d42883341c240b4ecf059707429c8aaa8d17cf) can consume completion requests for any alias registered on the proxy regardless of permission, so these players may lose backend argument completion for `/wg`.

- `/wireguard status` (alias `/wg status`) — live state (`RUNNING` explicitly indicates the `wireproxy` process is running, not a verified WireGuard handshake), PID, uptime, restart count, binary/config path, and last exit code/detail (never prints keys).
- `/wireguard start` — start `wireproxy` if stopped/unconfigured (gracefully validates config).
- `/wireguard stop` — cleanly stop `wireproxy` without triggering watchdog auto-restart.
- `/wireguard restart` — cleanly stop and restart `wireproxy`.
- `/wireguard reload` — re-read `wireproxy.conf` + environment overrides, re-validate client-only rules, and restart or halt gracefully.

## Project Structure

```text
wireguard-minecraft/
├── core/        # Binary extraction, client-only config/env manager, subprocess watchdog, shared command handler
├── fabric/      # Fabric & Quilt DedicatedServerModInitializer adapter
├── forge/       # Forge @Mod reflection-safe adapter (MC 1.18.2–1.21+)
├── neoforge/    # NeoForge @Mod reflection-safe adapter (MC 1.20.2–1.21+)
├── bukkit/      # Unified Bukkit/Spigot/Paper/Purpur/Folia JavaPlugin adapter
└── velocity/    # Velocity 3.1.0+ proxy adapter (velocity-plugin.json)
```

## Build & Release Packaging

### Fast Offline Build & Test (Default)
```bash
./gradlew build
```
Produces `build/libs/wireguard-minecraft-0.2.2-universal.jar` without downloading `wireproxy` archives (ideal for local dev & CI, or when using `WIREPROXY_BIN`).

### Release Build with Bundled `wireproxy` Binaries
```bash
./gradlew build -PbundleWireProxy=true
# Optionally pin a specific wireproxy release tag:
./gradlew build -PbundleWireProxy=true -PwireproxyVersion=1.1.3
```
The `fetchWireProxyBinaries` task downloads official `wireproxy` release archives (`linux-amd64`, `linux-arm64`, `windows-amd64`) from `windtf/wireproxy`, verifies archive SHA-256 checksums against `checksums.txt`, stages `/bin/<os>-<arch>/wireproxy(.exe)` + `.sha256` sidecars into the universal JAR, and `:verifyUniversalJar` verifies every descriptor, every bundled binary's SHA-256 against its packaged sidecar, zero stub leakage, and Java 17 classfile version (`<= 61`).

## Security Note

Never commit WireGuard private keys, preshared keys, or live configs (`*.conf`, `*.key`, `*.psk` are gitignored).

### Filesystem Trust Boundary

The wrapper trusts the OS user that runs the Minecraft server, and everything that user (including any other plugin or mod in the same JVM) can write. The checks below catch mistakes and links planted by *other* users, not a hostile process running as the same user:

- `wireproxy.conf`, a referenced `WGConfig`, the runtime snapshot, and the extracted binary must not be symbolic links. Config files are also opened with no-follow semantics, so a link swapped in after the check is refused. Snapshots are written to a new `0600` file and moved into place, never written through an existing path.
- No-follow only covers the last path component. The config directory and its parents may be symbolic links, and must not be writable by untrusted users.
- The snapshot and binary are verified right before each launch, but `wireproxy` is started by path. A process with the same user's privileges could still replace a file between verification and launch.
- `WIREPROXY_BIN` is trusted as configured: it is **not** checksum-verified. The path itself must not be a symbolic link (set it to the output of `readlink -f`, e.g. for Homebrew or Nix installs); symbolic links in parent directories are followed.

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

Licenses of the third-party components bundled in release JARs are in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Regenerate it when a bundled dependency or the Go toolchain changes.
