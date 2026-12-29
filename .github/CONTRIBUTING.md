# Contributing to OpenH2C (`github.com/openh2c`)

Thank you for contributing to **OpenH2C (`openh2c.org`)**!

## Core Engineering Invariants

1. **Zero Custom Client Software:** End-user devices run 100% unmodified WireGuard, IPsec (IKEv2), and OpenVPN clients. All H2C functionality belongs in VPN server plugins (`h2c-vpn-server`, `h2c-openvpn-plugin`), provider advertisement servers (`h2c-advd`), or home servers (`h2c-homed`).
2. **Strict Home `#domain` Privacy:** Never introduce endpoints, logs, or telemetry that expose cleartext `#domain` names publicly. Global registry operations operate exclusively on blinded `DomainCommitment` (`BLAKE3`) digests and `XChaCha20-Poly1305` encrypted `NS` envelopes.
3. **Memory Safety (`#![forbid(unsafe_code)]`):** Every pure-Rust crate (`h2c-core`, `h2c-advd`, `h2c-vpn-server`, `h2c-homed`, `h2c-admin`) enforces `#![forbid(unsafe_code)]`. Only `h2c-openvpn-plugin` may use `unsafe extern "C"` where strictly required by OpenVPN's C plugin ABI.
4. **Hybrid Classical + Post-Quantum Security:** All signatures and key exchanges must preserve hybrid security (requiring **both** the Curve448 component and the NIST FIPS 203/204/205 post-quantum component to verify).

## Pre-Submission Checklist

```bash
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets
cargo test --workspace
cargo package --workspace --no-verify --allow-dirty
```

## Security Disclosures

Please report cryptographic or protocol vulnerabilities privately to `security@openh2c.org` before opening a public GitHub issue.
