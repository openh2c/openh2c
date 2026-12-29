# `h2c-openvpn-plugin`

C-ABI shared library (`libh2c_openvpn_plugin.so` / `.dylib`) for stock OpenVPN servers that attaches unmodified OpenVPN clients directly to OpenH2C Cloud VLANs via `h2c-popd`.

## Build Shared Plugin via Cargo

```bash
cargo build --release -p h2c-openvpn-plugin
# Produces target/release/libh2c_openvpn_plugin.so
```

## License

MIT OR Apache-2.0
