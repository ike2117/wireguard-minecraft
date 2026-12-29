# WireGuard Minecraft

A cross-platform **userspace WireGuard client** for Minecraft servers, designed for meshing servers across sites or connecting to a remote proxy **without requiring root privileges, kernel modules, or OS-level TUN interfaces**.

> **Status:** Initial project scaffold (`0.1.0-SNAPSHOT`). Private repository.

## Goals

- **Userspace WireGuard client:** Pure-Java implementation of the WireGuard protocol (`Noise_IKpsk2`, X25519, ChaCha20-Poly1305, BLAKE2s, TAI64N) over standard UDP sockets.
- **No root / TUN required:** Works on restricted/containerized game hosts (Pterodactyl, Docker, shared hosting).
- **Cross-site meshing & remote proxies:** Route Minecraft traffic between backend servers, proxies (e.g., Velocity/BungeeCord), and remote sites over an encrypted WireGuard tunnel.
- **Broad platform support:** One shared core library wrapped by thin platform adapters.

## Supported Platforms

| Platform | Module | Notes |
| --- | --- | --- |
| Pure Java Core | `core` | Zero Minecraft dependencies; holds protocol, config, transport, and tunnel logic. |
| Fabric | `fabric` | Dedicated server lifecycle adapter (`fabric.mod.json`). |
| Forge | `forge` | Dedicated server lifecycle adapter (`META-INF/mods.toml`). |
| NeoForge | `neoforge` | Dedicated server lifecycle adapter (`META-INF/neoforge.mods.toml`). |
| Bukkit / Spigot / Paper / Folia | `bukkit` | Single plugin jar (`plugin.yml` with `folia-supported: true`). WireGuard I/O runs off the server/region thread. |

## Project Structure

```text
wireguard-minecraft/
├── core/        # Platform-agnostic WireGuard engine, config, and abstractions
├── fabric/      # Fabric mod adapter
├── forge/       # Forge mod adapter
├── neoforge/    # NeoForge mod adapter
└── bukkit/      # Unified Bukkit/Spigot/Paper/Folia plugin adapter
```

## Architecture

Keeping all networking, cryptography, and tunnel state inside `core` means:
1. Protocol and crypto behavior can be developed and unit-tested directly with JUnit without launching Minecraft.
2. Each loader/server module is only responsible for config directory lookup, logger bridging, server start/stop hooks, and command integration.
3. Folia region-thread safety is respected by keeping all tunnel I/O strictly on background threads.

## Development

### Requirements
- JDK 21+
- Gradle (via `./gradlew`)

### Build & Test
```bash
./gradlew build
```

Platform-specific loader plugins (Fabric Loom, NeoForge ModDevGradle, ForgeGradle, Paper API) are intentionally left unpinned in this initial scaffold so target Minecraft versions can be chosen cleanly before wiring loader compilation and shading/Jar-in-Jar packaging.

## Roadmap

- [ ] Config parser/serializer (`.conf`-compatible WireGuard format + Minecraft options)
- [ ] Crypto primitives (X25519, BLAKE2s, ChaCha20-Poly1305, HKDF, TAI64N)
- [ ] `Noise_IKpsk2` handshake and session key rotation
- [ ] UDP transport socket, persistent keepalive, and replay protection
- [ ] Userspace L3/L4 packet handling / TCP stream bridging for Minecraft & proxy traffic
- [ ] Wire loader Gradle plugins (`fabric-loom`, `ModDevGradle`, `ForgeGradle`, `paper-api`) and packaging (shade/JiJ)
- [ ] Admin commands for status, reload, and handshake diagnostics
- [ ] Integration tests against a real WireGuard peer (`wg-quick` / `wireguard-go`)

## Security Note

Never commit WireGuard private keys, preshared keys, or live peer configs (`*.conf`, `*.key`, `*.psk` are gitignored).
