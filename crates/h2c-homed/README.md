# `h2c-homed`

OpenH2C 24/7 Home PC & Router Personal Cloud daemon—featuring a native default-deny feature firewall, family-isolated + global `family` S3/WebDAV/plain-IP NFSv3 object storage, USB add-on storage pools & backups, ransomware-proof `BLAKE3` snapshots, isolated SQLite vaults, `.eml`/IMAP personal email hosting, Opt-In MS-RDPBCGR Remote Desktop gateway, Unicast DNS-SD LAN hairpinning, 1-tap `.mobileconfig` provisioning, and an embedded `:9801` admin web control panel.

## Install with Cargo

```bash
# From crates.io
cargo install h2c-homed

# Or directly from GitHub
cargo install --git https://github.com/openh2c/openh2c h2c-homed
```

## Quickstart

```bash
h2c-homed --domain "#my-home" --platform-mode homelab --panel-listen 0.0.0.0:9801
```

## License

MIT OR Apache-2.0
