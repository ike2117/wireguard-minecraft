# WireGuard Minecraft

A cross-platform **userspace WireGuard (`wireproxy`) wrapper** for Minecraft servers, designed for **meshing servers across different sites**, **exposing TCP services** (Minecraft, RCON), or **connecting to a remote proxy** without requiring root privileges, kernel modules, or OS-level TUN interfaces.

> **Status:** `wireproxy` subprocess wrapper, SHA-256 binary extraction, config/env resolution, watchdog, OP/console commands, and single universal polyglot JAR implemented (`0.1.0-SNAPSHOT`). Private repository.

## Architecture

Instead of reimplementing a TCP/IP stack and WireGuard protocol in Java, **WireGuard Minecraft** manages the battle-tested Go [`wireproxy`](https://github.com/windtf/wireproxy) binary (`wireguard-go` + gVisor userspace netstack) as a supervised child process:

- **Zero privileged operations:** Never invokes `wg-quick`, `ip`, `iptables`, or `/dev/net/tun`. Works inside Pterodactyl, Docker, Kubernetes, and shared Minecraft hosts.
- **Single universal polyglot JAR:** `build/libs/wireguard-minecraft-0.1.0-SNAPSHOT-universal.jar` targets **Java 17 bytecode** (`options.release = 17`, compatible with Java 17/21/25 and MC **1.17–1.21+**) with zero NMS and zero runtime library dependencies.
- **SHA-256 binary extraction:** Detects `linux-amd64`, `linux-arm64`, and `windows-amd64`, extracts `/bin/<os>-<arch>/wireproxy` (`.exe` on Windows) into `<configDir>/bin/`, applies POSIX executable permissions, and only re-extracts if missing or when the bundled SHA-256 checksum changes.
- **Daemon watchdog & log piping:** Pipes stdout and stderr asynchronously on daemon threads prefixed with `[WireProxy]`, automatically restarts unexpected exits with exponential backoff (`3s`, `6s`, `15s`, resetting after 60s of stable uptime), and cleanly tears down (`destroy()` → 3s grace period → `destroyForcibly()`) on server shutdown or JVM exit.
- **Folia-safe:** All subprocess I/O, watchdog monitoring, and admin control commands execute off Minecraft's main/region threads.

## Supported Platforms & Versions

| Platform | Drop-in Folder | Target Versions | Config Location |
| --- | --- | --- | --- |
| Fabric / Quilt | `mods/` | MC 1.18–1.21+ (Java 17+) | `config/wireguard-minecraft/wireproxy.conf` |
| Forge | `mods/` | MC 1.18.2–1.21+ (Java 17+) | `config/wireguard-minecraft/wireproxy.conf` |
| NeoForge | `mods/` | MC 1.20.2–1.21+ (Java 17+) | `config/wireguard-minecraft/wireproxy.conf` |
| Bukkit / Spigot / Paper / Purpur / Folia | `plugins/` | MC 1.17–1.21+ (Java 17+) | `plugins/WireGuardMinecraft/wireproxy.conf` |

Platform descriptors coexisting in the universal JAR:
- `fabric.mod.json` (`environment: "server"`, `fabricloader >= 0.14.0`, `java >= 17`)
- `META-INF/mods.toml` (`loaderVersion = [1,)`, `displayTest = IGNORE_ALL_VERSION`)
- `META-INF/neoforge.mods.toml` (`loaderVersion = [1,)`)
- `plugin.yml` (`api-version: '1.17'`, `folia-supported: true`)

## Configuration (`wireproxy.conf`)

On first boot, a default `wireproxy.conf` is generated in the platform config directory. If placeholder keys or example endpoints are detected, the plugin logs a clear warning and **halts tunnel startup gracefully without crashing the server**.

All valid `wireproxy` sections and directives (`[TCPServerTunnel]`, `[TCPClientTunnel]`, `[UDPProxyTunnel]`, `[Socks5]`, `[http]`, `WGConfig`, etc.) are passed through raw untouched:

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

# Expose the local Minecraft server (127.0.0.1:25565) on port 25565 of this WireGuard address:
[TCPServerTunnel]
ListenPort = 25565
Target = 127.0.0.1:25565

# Optional: RCON (TCP 25575)
# [TCPServerTunnel]
# ListenPort = 25575
# Target = 127.0.0.1:25575

# Optional: Outbound UDP tunnel to a remote mesh peer
# [UDPProxyTunnel]
# BindAddress = 127.0.0.1:24454
# Target = 10.66.66.1:24454
# InactivityTimeout = 60
```

> **UDP limitation:** `wireproxy` 1.1.3 has no `[UDPServerTunnel]`; it silently ignores unknown sections, so the plugin logs a warning if one is present. Local UDP services (Query, Simple Voice Chat) cannot be exposed *to* the WireGuard network. `[UDPProxyTunnel]` only forwards local UDP traffic to a remote peer.

Missing or malformed keys and `[TCPServerTunnel]` sections without `ListenPort`/`Target` also halt startup with an explanation, because `wireproxy` would exit immediately.

### Environment Variable Overrides (Docker / Pterodactyl)

Any of the following environment variables override the corresponding values in `wireproxy.conf`. When overrides are active, a temporary `.wireproxy-runtime.conf` is written with restrictive `0600` (`rw-------`) POSIX permissions and deleted on shutdown. Secrets are never logged.

| Environment Variable | Target Section / Option |
| --- | --- |
| `WG_PRIVATE_KEY` | `[Interface]` `PrivateKey` |
| `WG_ADDRESS` | `[Interface]` `Address` |
| `WG_MTU` | `[Interface]` `MTU` |
| `WG_PEER_PUBLIC_KEY` | `[Peer]` `PublicKey` |
| `WG_PRESHARED_KEY` | `[Peer]` `PresharedKey` |
| `WG_ENDPOINT` | `[Peer]` `Endpoint` |
| `WG_KEEPALIVE` | `[Peer]` `PersistentKeepalive` |
| `WG_BIND_ADDRESS` | First tunnel section `BindAddress` (for `[TCPServerTunnel]`, its port becomes `ListenPort`) |
| `WG_TARGET` | First tunnel section `Target` |
| `WIREPROXY_BIN` | Optional path to a pre-installed `wireproxy` executable (bypasses bundled extraction) |

## Admin & Console Commands

Available to **server console** and **OPs** (`wireguard.admin` on Bukkit/Spigot/Paper/Folia, OP level `>= 2` via reflective Brigadier on Fabric with Fabric API, Forge, and NeoForge):

- `/wireguard status` (alias `/wg status`) — live state, PID, uptime, restart count, binary/config path, and last exit code/detail (never prints private keys).
- `/wireguard start` — start `wireproxy` if stopped/unconfigured (gracefully validates placeholders).
- `/wireguard stop` — cleanly stop `wireproxy` without triggering watchdog auto-restart.
- `/wireguard restart` — cleanly stop and restart `wireproxy`.
- `/wireguard reload` — re-read `wireproxy.conf` + environment overrides, re-check placeholders, and restart or halt gracefully.

All lifecycle subcommands execute asynchronously off the server/region thread.

## Project Structure

```text
wireguard-minecraft/
├── core/        # Binary extraction, config/env manager, subprocess watchdog, shared command handler
├── fabric/      # Fabric & Quilt DedicatedServerModInitializer adapter
├── forge/       # Forge @Mod reflection-safe adapter (MC 1.18.2–1.21+)
├── neoforge/    # NeoForge @Mod reflection-safe adapter (MC 1.20.2–1.21+)
└── bukkit/      # Unified Bukkit/Spigot/Paper/Purpur/Folia JavaPlugin adapter
```

## Build & Release Packaging

### Fast Offline Build & Test (Default)
```bash
./gradlew build
```
Produces `build/libs/wireguard-minecraft-0.1.0-SNAPSHOT-universal.jar` without downloading `wireproxy` archives (ideal for local dev & CI, or when using `WIREPROXY_BIN`).

### Release Build with Bundled `wireproxy` Binaries
```bash
./gradlew build -PbundleWireProxy=true
# Optionally pin a specific wireproxy release tag:
./gradlew build -PbundleWireProxy=true -PwireproxyVersion=1.1.3
```
The `fetchWireProxyBinaries` task downloads official `wireproxy` release archives (`linux-amd64`, `linux-arm64`, `windows-amd64`) from `windtf/wireproxy`, verifies archive SHA-256 checksums against `checksums.txt`, stages `/bin/<os>-<arch>/wireproxy(.exe)` into the universal JAR, and `:verifyUniversalJar` verifies every descriptor, bundled binary, and Java 17 classfile version (`<= 61`).

## Security Note

Never commit WireGuard private keys, preshared keys, or live configs (`*.conf`, `*.key`, `*.psk` are gitignored).
