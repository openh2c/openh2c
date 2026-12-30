# OpenH2C Provider Integration Guide (`PROVIDERS.md`)

This guide explains how a **VPN provider** (WireGuard, IPsec IKEv2 / strongSwan, or OpenVPN) integrates with OpenH2C, what is **already built** in this repository versus what is **not yet built**, how **commercial services** interact with a user's `#domain` home cloud, and how end-user clients reach local services (**NFS**, **RDP**, **S3**, **WebDAV**, **DB**, **Mail**) securely over the VPN.

> **Core rule:** End-user VPN clients do **not** run any H2C software. All OpenH2C logic runs on the **VPN provider's servers** (POPs) and on the user's **home server / H2C-enabled router** (`h2c-homed`).

---

## 1. What a VPN Provider Is Responsible For

A participating VPN provider has four responsibilities:

1. **Authenticate stock VPN peers into a `#domain` Cloud VLAN**
   - Verify the connecting peer's existing WireGuard public key, IPsec IKEv2 `IDi` (optional cert SHA-256), or OpenVPN X.509 CN/cert SHA-256 against a signed `VlanMembershipCert` fetched from your `h2c-advd`.
   - Assign the peer its Cloud VLAN IPv4/IPv6 addresses, push the Cloud VLAN + routed home LAN CIDRs, and enforce source-IP anti-spoofing and root-signed L3/L4 `CapabilityRule` firewall policies.
2. **Connect clients across one or multiple VPN servers (POPs)**
   - **Single POP (already implemented):** `CloudVlanPopEngine` in [`h2c-vpn-server`](crates/h2c-vpn-server) places peers in the same `#domain` VRF and switches traffic locally (`ForwardOutcome::DeliveredLocal`) — including across mixed protocols (e.g., an OpenVPN phone talking to a WireGuard laptop or home gateway).
   - **Multiple POPs / multi-server (already implemented):** When a user's devices connect to different VPN servers (or even different POPs in different regions), `CloudVlanPopEngine` forwards traffic over a live UDP **POP-to-POP hybrid post-quantum trunk** (`X448 + ML-KEM-1024` + `XChaCha20-Poly1305`, returning `ForwardOutcome::ForwardedToRemotePop`). Routes and POP server IPs are synchronized through `h2c-advd` (`SignedRouteAnnouncement` + `AdvertisedVpnServer` rosters) and optionally emitted via RFC 4271/4760 BGP-4 (`BgpProxySpeaker` / FRRouting config generator).
3. **Advertise routes and public VPN server IPs (`h2c-advd`)**
   - Run `h2c-advd` to store signed `CloudVlanDescriptor`s, `VlanMembershipCert`s, per-POP `SignedRouteAnnouncement`s, and the provider's public `AdvertisedVpnServer` IP/port list so both internal POPs and commercial apps can discover where to reach a `#domain`.
   - Optionally expose authoritative UDP/TCP port 53 DNS so the OpenH2C global registry (`openh2c.org`) can delegate `#<label>` referrals to your servers without learning cleartext home names.
4. **Stay zero-knowledge & opt-in for global DNS / mail relay**
   - In global registry interactions, `#domain` names are blinded as 256-bit `BLAKE3` `DomainCommitment` hashes and `NS` delegations are encrypted with `XChaCha20-Poly1305`.
   - Optional: run `PopMxInboundRelay` (`crates/h2c-vpn-server/src/mx_relay.rs`) if you offer inbound SMTP port-25 relay to a customer's `h2c-homed` mail vault (`POST /v1/mail/mx-deliver`).

---

## 2. Architecture Overview

```text
  Stock VPN Client (Phone / Laptop)
  WireGuard | IPsec IKEv2 | OpenVPN   (NO H2C client software)
                 │
                 │ Encrypted VPN tunnel
                 ▼
  ┌─────────────────────────────────────────┐
  │  Provider VPN POP A  (h2c-popd)         │◄──┐
  │  • CloudVlanPopEngine (VRF + firewall)  │   │ Live UDP PQ Trunk
  │  • WG / strongSwan VICI / OpenVPN plugin│   │ X448 + ML-KEM-1024
  └──────────────┬──────────────────────────┘   │ XChaCha20-Poly1305
                 │                              ▼
                 │ Local VLAN switch   ┌─────────────────────────────────┐
                 │ or BGP-4 proxy      │  Provider VPN POP B  (h2c-popd) │
                 ▼                     └───────────────┬─────────────────┘
  ┌──────────────────────────┐                         │
  │  h2c-advd                │                         │ Encrypted VPN tunnel
  │  • Route & server-IP API │                         ▼
  │  • Auth DNS (UDP/TCP 53) │        ┌────────────────────────────────────┐
  └──────────────────────────┘        │  User's Home Server / Router       │
                                      │  h2c-homed (#my-home)              │
                                      │  • S3 / WebDAV / NFS (plain IP)    │
                                      │  • Isolated SQLite DB vaults       │
                                      │  • Opt-in RDP (:3389)              │
                                      │  • IMAP/SMTP mail vault            │
                                      └────────────────────────────────────┘
```

### Supported Server Plugins (All in This Repo)

| VPN Protocol | Server Integration | Crate / Module |
| --- | --- | --- |
| **WireGuard** | `WireGuardServerPlugin` + Linux kernel VRF/WG/`nftables` sync (`sync_peer_to_linux_kernel`) | `h2c-vpn-server` (`plugins`, `kernel_dataplane`) |
| **IPsec IKEv2 (strongSwan)** | `IpsecStrongSwanPlugin` + native binary VICI bridge (`/var/run/charon.vici`) | `h2c-vpn-server` (`plugins`, `vici`) |
| **OpenVPN** | C-ABI dynamic server plugin (`libh2c_openvpn_plugin.so`) talking over `/run/h2c/popd.sock` | `h2c-openvpn-plugin` + `h2c-vpn-server::ipc` |

> **Status check — Single vs. Multi-Server Cloud VLAN:** Both are **already implemented** in `h2c-vpn-server` and `h2c-advd` (local POP switching, multi-POP hybrid-PQ UDP trunking, BGP-4 route emission, and multi-provider `SearchDomain` discovery). Providers still need to integrate their own billing/account system with `h2c-admin` (or `h2c-advd`'s HTTP API) to provision `CloudVlanDescriptor`s and enroll peers automatically.

---

## 3. Minimal Provider Setup Flow

1. **Install or build the provider binaries:**
   ```bash
   cargo install h2c-advd h2c-vpn-server h2c-admin
   ```
   (For OpenVPN servers, also build `h2c-openvpn-plugin` to obtain `libh2c_openvpn_plugin.so`.)
2. **Start `h2c-advd`** (your provider's advertisement & route server) with a shared 32-byte control-plane secret (`X-H2C-Provider-Token`) and publish your VPN server IPs (`h2c-admin add-server-ip`).
3. **Start `h2c-popd` on each VPN POP**, pointing it at your `h2c-advd` URL, its POP operational identity, and its UDP trunk listener address so multiple POPs can mesh automatically for the same `#domain` Cloud VLAN.
4. **Hook your VPN server daemon to `h2c-popd`** (WireGuard directives, strongSwan VICI events, or `libh2c_openvpn_plugin.so`).
5. **Apply for accreditation** at [`https://openh2c.org`](https://openh2c.org) so your `provider_id`, `asn`, `advd_url`, and authoritative DNS servers are listed in the signed directory at `https://providers.openh2c.org/v1/providers`.

---

## 4. How Connected Clients Access Home Services ("Locally")

Once a stock VPN client connects to any POP on the user's `#domain` Cloud VLAN:

- It receives the Cloud VLAN subnet and internal DNS resolution (`*.home.arpa`).
- Because traffic travels **inside the encrypted VPN tunnel** (and across POPs via the hybrid-PQ UDP trunk), services run directly inside the private Cloud VLAN and feel completely local:

| Service | Default Address / Port | Security & Default-Deny Gate |
| --- | --- | --- |
| **S3 Object Storage** | `s3.home.arpa` (`:9000` / TLS `:9443`) | Default-deny `ObjectStorageOptInGrant`; member/family bucket isolation |
| **WebDAV (Files & Photos)** | `files.home.arpa` / `photos.home.arpa` | Same POSIX tree & `ObjectStorageOptInGrant` gate |
| **NFS File Mount** | `nfs.home.arpa:2049` (plain IP) | Encrypted by the VPN tunnel itself; gated by `ObjectStorageOptInGrant` |
| **Isolated Relational DB** | `db.home.arpa:9432` | Default-deny `DatabaseOptInGrant` + SQLite authorizer sandbox + field-level `XChaCha20-Poly1305` vaults |
| **Remote Desktop (RDP)** | `:3389` (TCP/UDP) | Opt-in only; blocked until an `RdpOptInGrant` is enabled on `HomeFeatureFirewall` |
| **Mail Vault (IMAP / ESMTP)** | `mail.home.arpa` (`:9143` / `:9587`) | Blocked until `MailVault` is enabled on `HomeFeatureFirewall` |

---

## 5. Commercial Services Connecting to `#home` (Photos, DB, Storage)

Commercial applications can discover a user's `#domain` across participating providers using `h2c-advd` (`MultiProviderSearchClient` / `h2c-admin search-domain`), then connect to `h2c-homed`'s API endpoints — either over `https://*.<vlan_prefix>.home.arpa` (signed by `ca.openh2c.org`), via native post-quantum `h2cs://#my-home`, or inside the Cloud VLAN.

### What Is Already Built Today

- **Object Storage (Photos, Documents, Backups) — `ShareCapabilityGrant`**
  - Implemented in `crates/h2c-core/src/h2cs.rs` and enforced in `crates/h2c-homed/src/s3_webdav.rs`.
  - Commercial apps pass a root-signed, account-free **`X-H2C-Share-Grant`** header (or query param) scoped strictly to:
    - Bucket + path prefix (e.g., `photos/2026/` or `family-photos/`)
    - Permission (`ReadOnly`, `UploadOnly`, or `ReadWrite`)
    - Expiration timestamp
  - Standard family-member HTTP authentication is also enforced for first-party access, and **all** storage access is rejected (`403 Forbidden`) unless the homeowner has enabled the feature via an `ObjectStorageOptInGrant`.
- **Isolated Relational DB Entries — `DbSchemaCapabilityToken`**
  - Implemented in `crates/h2c-core/src/h2cs.rs` and enforced in `crates/h2c-homed/src/db.rs` and `server.rs`.
  - Commercial apps pass a root-signed **`X-H2C-Db-Token`** header on `/v1/db/{db_scope}/*` scoped to a physically isolated SQLite database such as `corp:<owner_or_family>:<vendor_db>` (with SQLite `ATTACH`/`DETACH`/`PRAGMA` blocked so one app can never touch another app's or family member's database).
  - Requires an active `DatabaseOptInGrant` in `HomeFeatureFirewall`.
- **Transport Encryption**
  - Standard HTTPS clients can verify `*.<vlan_prefix>.home.arpa` via the OpenH2C Issuing CA (`https://ca.openh2c.org/v1/ca/root.pem`).
  - H2C-native apps can use **`h2cs://#my-home`** for end-to-end hybrid post-quantum encryption (`X448 + ML-KEM-1024` + `Ed448 + SLH-DSA-SHAKE-256f` + `XChaCha20-Poly1305`) with zero X.509 CA intermediaries.

### Commercial Integration Features (All Built & Tested)

All three commercial developer integration layers are implemented in `crates/h2c-homed/src/commercial.rs`, wired into S3, DB, `:9801`, and sealed reboot persistence (`control-plane.sealed.cbor`):

1. **OAuth2 / "Connect My Home Cloud" Consent Flow (with PKCE `S256`)**
   - `GET /oauth/authorize` renders the homeowner consent screen on `:9801` displaying the requesting app and exact `s3:...` / `db:...` scopes.
   - `POST /oauth/approve` issues a single-use 5-minute authorization code (`h2c_code_...`).
   - `POST /oauth/token` verifies `client_id`, `redirect_uri`, and PKCE `S256` (`code_verifier`), consumes the code, and returns an opaque Bearer key plus paired S3 SigV4 credentials.
2. **Unified Opaque API-Key Facade (`Authorization: Bearer h2c_ak_...` or `X-H2C-Api-Key`)**
   - Plaintext bearer keys are **never** stored on disk — only their `BLAKE3` digest is persisted inside the `XChaCha20-Poly1305`-sealed control plane.
   - Supports fine-grained space-separated scopes (`s3:readwrite:family-photos/2026/`, `db:migrate:corp:ryan:acme_photos`, `db:select:...`, `db:write:...`, `db:vault_read:...`).
   - Manage and revoke in 1 click via `GET / POST /api/panel/commercial/keys` and `DELETE /api/panel/commercial/keys/{key_id}` on `:9801`.
3. **Standard AWS Signature V4 (`AWS4-HMAC-SHA256`) Verification**
   - Every commercial API key also mints a scoped S3 keypair (`AKIAH2C...` + secret) verified in constant time against canonical request, date/region/service scope, and payload SHA-256 (`UNSIGNED-PAYLOAD` supported).
   - Unmodified S3 SDKs, `rclone`, and iOS/Android backup apps can upload photos/files directly to `s3.home.arpa` within the approved bucket/prefix scope.

---

## 6. No-Logs VPN Compatibility

OpenH2C is compatible with strict **no-logs** VPN operations because it separates **live in-memory routing** from **activity/traffic logging**:

- **No connection history, source-IP, or traffic logs:** `h2c-popd` holds active tunnel routes strictly in RAM to switch packets (or forward them across the UDP `:51880` POP-to-POP trunk). When a client disconnects, its route announcement is withdrawn — nothing needs to be logged to disk.
- **No DNS query logging:** Both `h2c-advd` and `root-dns.openh2c.org:53` answer `#<label>` referrals strictly in volatile memory using blinded 256-bit `BLAKE3` commitments, never exposing or logging cleartext home `#domain` names.
- **Minimal static state required:** Like any multi-device VPN/mesh, a provider holds only the customer's `CloudVlanDescriptor` (static `10.x.y.0/24` overlay), `VlanMembershipCert` public-key bindings (to authorize connecting peers), and ephemeral active-session routes in memory.
- **Operator guidance:** Keep reverse-proxy access logs disabled on `h2c-advd` / DNS endpoints and state clearly in your privacy policy that Cloud VLAN routing state lives in RAM only, with zero browsing, DNS, timestamp, or real-world source-IP logging.
