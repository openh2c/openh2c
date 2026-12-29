# OpenH2C (`openh2c.org`): Home-to-Cloud Routing & Personal Home Cloud — Protocol Specification (`v0.6`)

**OpenH2C (`https://openh2c.org`, GitHub: `https://github.com/openh2c`)** is the open-source foundation and protocol ecosystem for **H2C (Home-to-Cloud Routing)**: a **server-side routing, private `#domain` naming, Cloud VLAN plugin system, and 24/7 Home Personal Cloud (`h2c-homed`)** for **WireGuard**, **IPsec (IKEv2 / strongSwan)**, and **OpenVPN**.

H2C requires **zero custom VPN software on client devices**. End users connect using completely unmodified, off-the-shelf VPN clients (built-in iOS/Android/macOS/Windows IKEv2 IPsec, stock WireGuard apps, stock OpenVPN clients, or standard home router VPN clients). User and application inputs are **strictly extensionless `#<name>` identifiers** (such as **`#my-home`**—no `.com` or ICANN TLD suffixes) and **remain strictly private for home use**.

---

## 1. Core Architectural & Privacy Principles

1. **Zero-Knowledge Home `#domain` Privacy (`openh2c.org` Never Learns Cleartext Home Domains):**
   - Because H2C is designed for private residential networks, **`openh2c.org` and `log.openh2c.org` never accept, store, list, or expose cleartext `#domain` names**.
   - Every registration commits only to a blinded 256-bit `BLAKE3` digest:
     $$\text{DomainCommitment} = \text{BLAKE3}_{\text{derive\_key}}(\texttt{"H2C-v1-PRIVATE-DOMAIN-COMMITMENT"}, \texttt{"\#my-home"})$$
   - Delegated VPN provider `NS` records inside `RootZoneClaim` are encrypted using **`XChaCha20-Poly1305`** under a key derived from `#my-home` (`"H2C-v1-PRIVATE-DOMAIN-NS-KEY"`) with `AAD = DomainCommitment`.
   - Availability checks (`GET https://api.openh2c.org/v1/domains/check/{64-hex-commitment}`) compute the `BLAKE3` commitment **locally on the client/browser** before querying `api.openh2c.org`. Cleartext `#domain` inputs are actively rejected (`400 cleartext_domain_rejected`), and **no public zonefile dump exists**.
2. **Opt-In Global DNS (`#my-home.`) Over RFC 1035 / RFC 2181 §11:**
   - Under **RFC 1035** and **RFC 2181 §11**, DNS wire labels carry `#` (`0x23`) natively as a single top-level label (`\x08#my-home\x00`), completely disjoint from ICANN's `[a-z0-9-]` TLDs.
   - When an opt-in resolver queries `root-dns.openh2c.org` (`UDP/TCP 53`) for `#my-home.`, the Root DNS server computes `DomainCommitment` and decrypts the delegated VPN provider `NS` records **strictly in volatile RAM** without logging or persisting `#my-home`.
3. **121-Byte Post-Quantum Root Key Fits in One DNS `TXT` Record:**
   - `Ed448` public key (57 bytes) + `SLH-DSA-SHAKE-256f` public key (64 bytes) = **121 bytes** (`164` Base64 characters), fitting inside a single 255-byte RFC 1035 `TXT` string (`"v=h2c1; pk=<164B>; vlan=<64hex>"`).
4. **100% Unmodified VPN Clients & Cross-Protocol Cloud VLAN:**
   - Phones on 5G (WireGuard), traveling laptops (OpenVPN), and home routers (IPsec IKEv2) connect to their VPN provider POPs as normal and share an isolated dual-stack **Cloud VLAN** (`10.x.y.0/24` + `fdxx:xxxx:xxxx::/48` + routed home LAN subnets like `192.168.1.0/24`) supporting standard commercial IP applications (SMB, SSH, RDP, NVR cameras, media servers).
5. **Multi-Provider Server IP Advertisements & Standard BGP-4 Proxy Emission:**
   - VPN providers advertise their server/proxy IPv4 & IPv6 addresses in DNS (`A`, `AAAA`, RFC 9460 `SVCB`) and CBOR/HTTP (`/v1/provider/servers`, `/v1/search/domain/{domain}`), while `h2c-popd --bgp-peer` speaks standard **RFC 4271 + RFC 4760 (IPv4 & IPv6 MP-BGP + 4-byte ASN) BGP-4** to emit and withdraw Cloud VLAN Server / Proxy prefixes.

---

## 2. `openh2c.org` Subdomain Architecture

| Domain / Subdomain | Daemon / Stack | Purpose |
| :--- | :--- | :--- |
| **`openh2c.org`** | **Web Portal (separate web repo)** | Foundation portal, client-side `BLAKE3` zero-knowledge `#domain` availability checker, accredited VPN provider directory, witness STH monitor, and registrar onboarding applications. |
| **`api.openh2c.org`** | **OpenH2C Registry API** | Zero-knowledge `#domain` availability checks (`/v1/domains/check/{commitment}`) and registrar-authenticated `RootZoneClaim` submissions (`/v1/domains/claims`) with 30-day renewal grace enforcement. |
| **`log.openh2c.org`** | **OpenH2C Transparency Log** | Post-quantum `SignedTreeHead` checkpoints (`/v1/log/sth`), independent VPN provider witness cosignatures (`/v1/log/witness`), and paginated blinded transparency-log auditing (`/v1/log/entries`). |
| **`providers.openh2c.org`** | **OpenH2C Provider Directory** | Foundation-signed bootstrap directory of accredited H2C VPN providers (`/v1/providers` and `/v1/providers/signed`). |
| **`ca.openh2c.org`** | **OpenH2C Global Root CA** | Zero-knowledge `OpenH2C Global Root CA` (`/v1/ca/root.pem`, `/v1/ca/issue-home-cert`) issuing cross-home MITM-proof TLS 1.3 certs strictly scoped to `*.<vlan-prefix>.home.arpa` via post-quantum proof-of-possession. |
| **`root-dns.openh2c.org`** | **OpenH2C Root DNS** | Opt-in RFC 1035 `UDP/TCP 53` Root DNS responder resolving `#my-home.` referrals in volatile RAM from blinded commitments. |

---

## 2.5. `h2c-homed` — 24/7 Home PC & Router Personal Cloud

`h2c-homed` installs onto any 24/7 home PC or H2C-enabled router so households replace corporate cloud storage, email, and SaaS PII honeypots with sovereign home storage:

1. **Native Default-Deny Feature Firewall (`HomeFeatureFirewall`):**
   - Unused features (`ObjectStorage`, `NfsFileMount`, `RelationalDatabase`, `RdpRemoteControl`, `MailVault`, `BuddyBackup`) remain closed at the socket, route, Unicast DNS-SD, Cloud VLAN POP (`CapabilityRule::DefaultDenyUnusedServices`), and Linux kernel `nftables` levels until explicitly activated via signed **`ObjectStorageOptInGrant`**, **`DatabaseOptInGrant`**, or **`RdpOptInGrant`** tokens.
2. **Family Member Account Isolation + Shared Global `family` Namespace:**
   - Each family member gets strictly isolated private folders (`users/<member>/{documents,downloads,photos,mail,backups}`) and private DB vaults (`member:<member>:<db>`), alongside a shared household **`family`** namespace (`family/{documents,downloads,photos,mail,backups}` and `family:<db>`).
3. **USB Add-On Storage Extension & Offline USB Backups:**
   - External USB SSDs/HDDs attach dynamically as `StorageExtension` (expanding the main drive across unified S3/WebDAV/NFS namespaces via collection pinning or capacity overflow) and/or `BackupTarget` (`BLAKE3`-verified snapshot + SQLite DB backups).
4. **Open-Source Reference Router & Home-Lab Admin Web Portal (`http://10.0.0.1:9801`):**
   - Embedded single-binary web UI (`--panel-listen 0.0.0.0:9801`) and `/api/panel/*` OEM JSON API for router manufacturers and home-lab hosts:
     - **`--platform-mode router-nvram` (Built-In H2C Router):** Displays live read-only VPN connection telemetry from mainboard NVRAM / Linux network interfaces (`wg0`/`ipsec0`/`tun0`), links to the router's mainboard HTTPS UI, and prevents conflicting edits (`409 Conflict`).
     - **`--platform-mode homelab` (24/7 Home PC / Server):** Allows editing the VPN provider, `h2c-advd` endpoint, transport (`WireGuard`/`IPsec`/`OpenVPN`), and server address while rendering ready-to-activate native OS VPN configs.
   - Manages first-boot admin setup, default-deny feature firewall toggles, family member accounts & 1-tap `.mobileconfig` downloads, USB add-on drives, ransomware-proof `BLAKE3` snapshots, vault DB tokens, share links, Opt-In RDP sessions, and the local `BLAKE3` audit ledger.
5. **Unified Multi-Protocol Storage, `.eml` Mail, Isolated SQLite DBs & Opt-In RDP:**
   - **Application APIs (`h2c://`, post-quantum `h2cs://#my-home`, and Dual-CA TLS 1.3 `https://s3.home.arpa` / `https://s3.<vlan>.home.arpa`)** + **Corporate TLS 1.3 Raw Public Key (`RFC 7250` / DANE) Opt-In** + **`SuiteId` version byte agility**.
   - **Plain-IP NFSv3 (`nfs.home.arpa:2049`) & IMAP4rev1 (`mail.home.arpa`)** running without double-TLS overhead inside the VPN-encrypted Cloud VLAN, **Automatic LAN Hairpinning (`1–10 Gbps` at home)**, **Unicast DNS-SD (`RFC 6763`)**, **Ransomware-Proof `BLAKE3` Snapshots**, **Zero-Knowledge Home-to-Home Buddy Backup**, **Anti-Honeypot Isolated SQLite Databases** (`XChaCha20-Poly1305` sealed vault columns + corporate schema migration + 1-click revocation), **Opt-In MS-RDPBCGR Remote Desktop (`rdp.home.arpa:3389`)** with live 1-click kill switch, and **1-Tap `.mobileconfig` / Cross-Platform Onboarding**.

---

## 3. Cryptographic Suite (`H2C-SUITE-1-HYBRID-PQ`)

| Property | Bitcoin (`secp256k1` + `SHA-256`) | OpenH2C (`H2C-SUITE-1-HYBRID-PQ`) |
| :--- | :--- | :--- |
| **Classical Curve Security** | ~128-bit (`secp256k1`) | **~224-bit (`Ed448` / `X448` Goldilocks curve, RFC 8032 / 7748)** |
| **Quantum Resistance** | None (broken by Shor's algorithm) | **NIST Category-5 Hybrid PQ (`SLH-DSA-SHAKE-256f`, `ML-DSA-87`, `ML-KEM-1024`)** |
| **Home Domain Privacy** | Public pseudonymous ledger | **Zero-knowledge `BLAKE3` domain commitments + `XChaCha20-Poly1305` encrypted `NS` envelopes** |
| **Root DNS Key Footprint** | N/A | **121 bytes total (`57B Ed448 + 64B SLH-DSA`) — fits in 1 DNS `TXT` RR** |
| **Hash / KDF & Trunk AEAD** | `SHA-256` / `RIPEMD-160` | **`BLAKE3` + `XChaCha20-Poly1305` (192-bit nonce, 64-pkt anti-replay window)** |

---

## 4. Repository Layout (`github.com/openh2c/openh2c`)

```text
openh2c/
├── README.md                       # Organization overview, quickstart & architecture guide
├── OVERVIEW.md                     # Protocol & zero-knowledge registry specification
├── Cargo.toml                      # Rust 2024 workspace manifest
├── LICENSE-MIT / LICENSE-APACHE    # Dual MIT / Apache-2.0 open-source licenses
├── .github/
│   ├── CONTRIBUTING.md             # Contributor & security disclosure guidelines
│   └── workflows/
│       ├── ci.yml                  # GitHub Actions CI (Rust workspace build, test & cargo package verification)
│       └── release.yml             # Automated GitHub Release binaries (cargo-binstall) & crates.io publishing
├── brand/                          # OpenH2C vector SVGs, app icons & GitHub organization profile icons
└── crates/
    ├── h2c-core/                   # Hybrid-PQ crypto, blinded DomainCommitment, RootZoneLog, Cloud VLANs & POP PQ trunk
    ├── h2c-advd/                   # VPN provider advertisement server, RFC 1035/SVCB DNS & MultiProviderSearchClient
    ├── h2c-vpn-server/             # `h2c-popd` daemon, BGP-4 speaker, strongSwan VICI & WG/IPsec/OpenVPN server plugins
    ├── h2c-openvpn-plugin/         # `libh2c_openvpn_plugin.so` C FFI shared library for OpenVPN servers
    ├── h2c-homed/                  # `h2c-homed` 24/7 home PC/router daemon (S3/NFS/WebDAV, USB pool, SQLite vaults, Mail, RDP, :9801 UI)
    └── h2c-admin/                  # `h2c-admin` CLI for VPN providers & domain administration
```
