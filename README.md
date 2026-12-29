# WireGuard Minecraft

A cross-platform **userspace WireGuard client** for Minecraft servers, designed for **meshing servers across different sites** or **connecting to a remote proxy** without requiring root privileges, kernel modules, or OS-level TUN interfaces.

> **Status:** Core WireGuard protocol, cryptography, UDP transport, and universal cross-platform packaging implemented (`0.1.0-SNAPSHOT`). Private repository.

## Why One Universal JAR?

This project builds **a single universal JAR** (`build/libs/wireguard-minecraft-0.1.0-SNAPSHOT-universal.jar`, ~86 KB, zero runtime dependencies) that drops straight into `mods/` or `plugins/` across all major server platforms and Minecraft versions:

- **Java 17 bytecode (`options.release = 17`):** Runs natively on Java 17, Java 21, and Java 25 (covering Minecraft **1.17–1.21+**).
- **Zero NMS & zero third-party runtime dependencies:** All cryptography uses standard JDK 17+ JCA (`X25519`, `ChaCha20-Poly1305`) plus pure-Java `BLAKE2s`, `HMAC-BLAKE2s`/`HKDF`, `HChaCha20`/`XChaCha20-Poly1305`, and `TAI64N`. No shading conflicts with Guava, Netty, SLF4J, or BouncyCastle.
- **Coexisting platform descriptors:**
  - `fabric.mod.json` (`fabricloader >= 0.14.0`, `java >= 17`) — loaded by **Fabric** and **Quilt**.
  - `META-INF/mods.toml` (`loaderVersion = [1,)`, `displayTest = IGNORE_ALL_VERSION`) — loaded by **Forge 1.18–1.21+** and **NeoForge 1.20.2–1.20.4**.
  - `META-INF/neoforge.mods.toml` (`loaderVersion = [1,)`) — loaded by **NeoForge 1.20.5–1.21+**.
  - `plugin.yml` (`api-version: '1.17'`, `folia-supported: true`) — loaded by **Bukkit, Spigot, Paper, Purpur, and Folia 1.17–1.21+**.
- **Version-resilient adapters:** Fabric and Bukkit bind only to stable, version-independent loader APIs (`DedicatedServerModInitializer` / `JavaPlugin`); Forge and NeoForge carry `@Mod("wireguard_minecraft")` (compiled against minimal compile-only stubs that are never packaged) and bind `FMLPaths` / `EVENT_BUS` reflectively with graceful fallback.
- **Folia-safe threading:** Every UDP socket read/write, handshake, rekey timer, and keepalive runs strictly on dedicated daemon threads off Minecraft's main/region threads.

## Supported Platforms & Versions

| Platform | Drop-in Folder | Target Versions | Config Location |
| --- | --- | --- | --- |
| Fabric / Quilt | `mods/` | MC 1.18–1.21+ (Java 17+) | `config/wireguard-minecraft/wireguard.conf` |
| Forge | `mods/` | MC 1.18.2–1.21+ (Java 17+) | `config/wireguard-minecraft/wireguard.conf` |
| NeoForge | `mods/` | MC 1.20.2–1.21+ (Java 17+) | `config/wireguard-minecraft/wireguard.conf` |
| Bukkit / Spigot / Paper / Purpur / Folia | `plugins/` | MC 1.17–1.21+ (Java 17+) | `plugins/WireGuardMinecraft/wireguard.conf` |

## Implemented Features

- **Pure-Java WireGuard Cryptography (`core`):**
  - `BLAKE2s` (RFC 7693 unkeyed 256-bit `Hash` and keyed 128-bit `Mac`)
  - `HMAC-BLAKE2s` (RFC 2104) + WireGuard `Kdf1` / `Kdf2` / `Kdf3`
  - `X25519` (RFC 7748 via JDK `X25519` with clamping and constant-time low-order point rejection)
  - `ChaCha20-Poly1305` AEAD (RFC 8439) + `HChaCha20` / `XChaCha20-Poly1305` (Cookie Reply)
  - Strictly monotonic `TAI64N` timestamp generator & unsigned comparator
  - Constant-time comparisons and key zeroization helpers
- **`Noise_IKpsk2` Protocol Engine (`core`):**
  - Handshake Initiation (Type 1, 148 bytes) creation & authenticated parsing (MAC1/MAC2, TAI64N replay protection)
  - Handshake Response (Type 2, 92 bytes) creation & authenticated parsing (with optional PresharedKey)
  - Cookie Reply (Type 3, 64 bytes) creation & decryption
  - Transport Data (Type 4) encryption & decryption with 16-byte padding alignment and IPv4/IPv6 padding trimming
  - RFC 6479 4032-bit sliding anti-replay window (checked prior to decryption, committed strictly after AEAD verification)
- **UDP Transport & Tunnel Lifecycle (`WireGuardClient`):**
  - `DatagramChannel` on dedicated daemon receiver & timer threads
  - Automatic handshake initiation, 5s retransmission, 120s rekeying, 180s session expiry, and `PersistentKeepalive`
  - Passive responder & dynamic endpoint roaming support (enabling peer-to-peer server meshing)
  - Clean shutdown with zeroization of all static, ephemeral, session, and cookie key material
- **Configuration (`WireGuardConfigParser`):**
  - Standard `wg-quick` `.conf` INI parsing & serialization (`[Interface]` and `[Peer]`), IPv4 & IPv6 CIDR parsing/matching, bracketed IPv6 endpoints, plus optional `[Minecraft]` options
  - Automatic `wireguard.conf.example` generation (with a fresh keypair) on first server boot if `wireguard.conf` is absent
- **Admin Command (Bukkit/Paper/Folia):**
  - `/wireguard status` (alias `/wg`), `/wireguard reload` (async off-thread), `/wireguard handshake`

## Configuration Example

On first launch, a documented `wireguard.conf.example` with a freshly generated keypair is created in the platform config directory. Copy it to `wireguard.conf` and edit:

```ini
[Interface]
PrivateKey = <your-base64-32-byte-private-key>
Address = 10.66.66.2/32
MTU = 1420

[Peer]
PublicKey = <server-base64-32-byte-public-key>
# PresharedKey = <optional-base64-32-byte-preshared-key>
Endpoint = wg.example.com:51820
AllowedIPs = 10.66.66.0/24
PersistentKeepalive = 25

[Minecraft]
AutoStart = true
# Forward = 25565 -> 10.66.66.1:25565
```

## Project Structure

```text
wireguard-minecraft/
├── core/        # Zero-dependency WireGuard crypto, Noise_IKpsk2, config, and UDP engine
├── fabric/      # Fabric & Quilt DedicatedServerModInitializer adapter
├── forge/       # Forge @Mod reflection-safe adapter (MC 1.18–1.21+)
├── neoforge/    # NeoForge @Mod reflection-safe adapter (MC 1.20.2–1.21+)
└── bukkit/      # Unified Bukkit/Spigot/Paper/Purpur/Folia JavaPlugin adapter
```

## Build & Test

### Requirements
- JDK 17+ (builds cleanly on JDK 17, 21, and 25; emits Java 17 bytecode)

### Commands
```bash
./gradlew build
```

Output distributable:
- `build/libs/wireguard-minecraft-0.1.0-SNAPSHOT-universal.jar` (verified by `:verifyUniversalJar` for all 4 platform descriptors, zero stub leakage, and Java 17 classfile version `<= 61`).

## Roadmap

- [x] Config parser/serializer (`.conf`-compatible WireGuard format, IPv4/IPv6 CIDR, `[Minecraft]` options)
- [x] Pure-Java crypto primitives (BLAKE2s, HMAC/HKDF, X25519, ChaCha20-Poly1305, XChaCha20-Poly1305, TAI64N)
- [x] `Noise_IKpsk2` handshake (Types 1, 2, 3) and symmetric Transport Data (Type 4) with RFC 6479 replay window
- [x] UDP transport (`DatagramChannel`), persistent keepalive, rekey/expiry timers, and loopback UDP integration tests
- [x] Single universal JAR packaging for Fabric/Quilt, Forge, NeoForge, and Bukkit/Spigot/Paper/Folia
- [ ] Userspace TCP/IP stack (L3/L4) & port-forwarding bridge for `Forward` rules (Minecraft server & Velocity/BungeeCord proxy traffic)
- [ ] Multi-peer mesh routing table (`AllowedIPs` longest-prefix match across multiple `[Peer]` entries)
- [ ] Brigadier admin commands on Fabric, Forge, and NeoForge
- [ ] Live interoperability test suite against kernel `wg-quick` / `wireguard-go`

## Security Note

Never commit WireGuard private keys, preshared keys, or live peer configs (`*.conf`, `*.key`, `*.psk` are gitignored).
