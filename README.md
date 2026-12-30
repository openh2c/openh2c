# OpenH2C (`openh2c.org`)

<p align="center">
  <img src="brand/openh2c-app-icon-512.png" alt="OpenH2C" width="128" height="128" />
</p>

**Private Home-to-Cloud Routing, Zero-Knowledge `#domain` Registry, 24/7 Home Personal Cloud (`h2c-homed`), and Post-Quantum Cloud VLAN Server Plugins for WireGuard, IPsec, and OpenVPN.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

OpenH2C (`https://openh2c.org`) enables home networks (e.g. `#my-home`) and traveling devices to share an isolated dual-stack **Cloud VLAN** across existing VPN providers—with **100% unmodified stock WireGuard, IPsec (IKEv2), and OpenVPN clients**—secured by hybrid classical + post-quantum cryptography (`Ed448 + SLH-DSA-SHAKE-256f`, `Ed448 + ML-DSA-87`, `X448 + ML-KEM-1024`, `BLAKE3`, and `XChaCha20-Poly1305`).

---

## Install with Cargo

### 1. Install Daemons & CLI Tools (`crates.io` or GitHub)

```bash
# Install the 24/7 Home PC & Router Personal Cloud + :9801 Web Control Panel
cargo install h2c-homed

# Install VPN Provider POP, Advertisement & Admin tools
cargo install h2c-advd h2c-vpn-server h2c-admin
```

To install directly from GitHub (or install prebuilt release binaries via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall)):

```bash
# Direct from GitHub
cargo install --git https://github.com/openh2c/openh2c h2c-homed
cargo install --git https://github.com/openh2c/openh2c h2c-advd h2c-vpn-server h2c-admin

# Prebuilt binaries via cargo-binstall
cargo binstall h2c-homed
```

### 2. Add as a Rust Library Dependency

```bash
# Core hybrid-PQ crypto, zero-knowledge #domain commitments & capability tokens
cargo add h2c-core

# Or directly from GitHub
cargo add --git https://github.com/openh2c/openh2c h2c-core
```

---

## Key Highlights

- **Strict Home Domain Privacy (Zero-Knowledge Registry):** Home `#domain` names are never exposed in public zonefiles or cleartext transparency logs. `openh2c.org` stores only blinded 256-bit `BLAKE3` commitments (`DomainCommitment`) and `XChaCha20-Poly1305`-encrypted `NS` envelopes.
- **Zero Custom Client Software:** Works natively with built-in OS IPsec (IKEv2), official WireGuard apps, OpenVPN clients, and home routers. All H2C logic runs on VPN provider servers (`h2c-popd`, `libh2c_openvpn_plugin.so`, `h2c-advd`) and home nodes (`h2c-homed`).
- **24/7 Home Personal Cloud (`h2c-homed` + `:9801` Web Portal):** Native default-deny feature firewall (`OptInGrant` + live Linux kernel `nftables` enforcement), `XChaCha20-Poly1305`-sealed control-plane reboot persistence, 24-word mnemonic & `K-of-N` Shamir Secret Sharing key recovery, family-member account isolation + global `family` namespace, unified S3 / WebDAV / plain-IP NFSv3 storage, USB add-on storage extension & offline backups, isolated SQLite vaults, `.eml` + IMAP4rev1 (`:9143`) + ESMTP (`:9587`) + Cloud VLAN MX mail relay, Opt-In MS-RDPBCGR Remote Desktop gateway, Unicast DNS-SD LAN hairpinning, and 1-tap `.mobileconfig` device onboarding.
- **Extensionless `#my-home` Naming + Standard BGP-4:** Carries `#<label>` names natively over RFC 1035 / RFC 2181 §11 DNS (`121-byte` post-quantum root key in a single `TXT` record) while `h2c-popd` emits Cloud VLAN server/proxy prefixes via standard RFC 4271 / RFC 4760 BGP-4.

See [OVERVIEW.md](OVERVIEW.md) for the full architectural and cryptographic specification, [PROVIDERS.md](PROVIDERS.md) for the VPN provider integration summary, and the [**OpenH2C VPN Provider Implementation Manual (PDF)**](https://openh2c.org/downloads/OpenH2C-VPN-Provider-Manual.pdf) for the complete step-by-step OpenVPN, IPsec IKEv2 (strongSwan), and WireGuard deployment guide.

---

## Workspace Crates

| Crate | Binary / Library | Description |
| :--- | :--- | :--- |
| `h2c-core` | Library (`#![forbid(unsafe_code)]`) | Hybrid-PQ crypto (`SuiteId` agility), `h2c://`/`h2cs://`, blinded `DomainCommitment`, family & default-deny `OptInGrant` tokens, X.509v3 CA, and POP PQ trunk. |
| `h2c-homed` | Binary (`h2c-homed`) + Lib | 24/7 Home PC / Router daemon & embedded `:9801` Admin Web Panel (S3/WebDAV/NFSv3, USB pool, snapshots, Buddy Backup, `.eml`/IMAP, SQLite vaults, Opt-In RDP, DNS-SD). |
| `h2c-advd` | Binary (`h2c-advd`) + Lib | VPN provider advertisement server, server-IP roster, RFC 1035 / RFC 9460 (`SVCB`) DNS server, and `MultiProviderSearchClient` SDK. |
| `h2c-vpn-server` | Binary (`h2c-popd`) + Lib | Cloud VLAN virtual router, RFC 4271/4760 BGP-4 speaker, strongSwan VICI bridge, and WireGuard / IPsec / OpenVPN server plugins. |
| `h2c-openvpn-plugin` | `cdylib` (`libh2c_openvpn_plugin.so`) | C-ABI FFI plugin for stock OpenVPN servers attaching unmodified clients to H2C Cloud VLANs. |
| `h2c-admin` | Binary (`h2c-admin`) | Operator & registrar CLI (`provision-vlan`, `enroll-peer`, `add-server-ip`, `register-root-domain`, `domain-commitment`, `resolve-dns`). |

---

## Quickstart from Source

```bash
# Run full workspace test suite
cargo test --workspace

# Start your 24/7 Home Personal Cloud & :9801 Web Control Panel
cargo run -p h2c-homed -- \
  --domain "#my-home" \
  --platform-mode homelab \
  --panel-listen 0.0.0.0:9801
```

### Turn-Key Deployment Targets (`packaging/`)

- **Linux `systemd`:** `sudo H2C_HOME_DOMAIN='#my-home' bash packaging/install.sh` (installs `packaging/systemd/h2c-homed.service`, `h2c-popd.service`, `h2c-advd.service`).
- **Docker / Home-Lab Compose:** `docker compose -f packaging/docker/docker-compose.yml up -d`
- **OpenWrt / H2C Router OEMs:** `packaging/openwrt/` (`Makefile`, `procd` `h2c-homed.init` in `router-nvram` mode, and `/etc/config/h2c` UCI config).

### Publishing Workspace Crates to `crates.io`

Cargo publishes workspace crates automatically in topological dependency order (`h2c-core` -> `h2c-advd` -> `h2c-vpn-server` / `h2c-admin` / `h2c-homed` -> `h2c-openvpn-plugin`):

```bash
cargo publish --workspace --dry-run
cargo publish --workspace
```

---

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
