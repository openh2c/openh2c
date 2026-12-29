//! `h2c-popd` — H2C Multi-VPN POP Server Daemon.
//!
//! Runs on each WireGuard, IPsec (strongSwan), and/or OpenVPN server POP:
//! - Loads the POP's post-quantum operational identity (`PopOperationalIdentity`) and account
//!   delegations (`OperationalDelegation`), or generates a fresh POP keypair on `--generate-pop-key`.
//! - Registers the POP's public VPN server IP addresses (`--advertise-server`) with `h2c-advd`.
//! - Runs the UDP `X448 + ML-KEM-1024` POP-to-POP Cloud VLAN trunk listener (`--trunk-listen`).
//! - Exposes the local POP Unix socket (`--ipc-socket`) for `libh2c_openvpn_plugin.so` & WireGuard hooks.
//! - Optionally attaches live to strongSwan's `/var/run/charon.vici` socket (`--strongswan-vici`).

#![forbid(unsafe_code)]

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use clap::Parser;
use h2c_advd::AdvdClient;
use h2c_core::{
    AdvertisedVpnServer, IpCidr, OperationalDelegation, PopOperationalIdentity, VpnTransport,
    cbor::to_canonical_cbor,
};
use h2c_vpn_server::{
    BgpProxySpeaker, BgpSpeakerConfig, CloudVlanPopEngine, IpsecStrongSwanPlugin, MxCloudVlanRoute,
    PopEngineConfig, PopMxInboundRelay, ipc::spawn_pop_ipc_server, render_frrouting_bgp_config,
    vici::run_strongswan_vici_bridge,
};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "h2c-popd", version, about)]
struct Cli {
    /// Generate a new POP operational secret key (`--pop-key`) and public bundle (`--out-public`) then exit.
    #[arg(long)]
    generate_pop_key: bool,

    /// POP identifier used when `--generate-pop-key` is passed (e.g. `as64512.pop-chi1`).
    #[arg(long)]
    pop_id: Option<String>,

    /// Output path for the POP public bundle CBOR when `--generate-pop-key` is used.
    #[arg(long)]
    out_public: Option<PathBuf>,

    /// Path to this POP's secret `PopOperationalIdentity` CBOR file.
    #[arg(long, default_value = "/etc/h2c/pop.key")]
    pop_key: PathBuf,

    /// Provider identifier advertised in SRAs (e.g. `as64512.provider-a`).
    #[arg(long, default_value = "as64512.provider-default")]
    provider_id: String,

    /// Base URL of the provider's `h2c-advd` advertisement server.
    #[arg(long, default_value = "http://127.0.0.1:8472")]
    advd_url: String,

    /// Optional 64-char hex provider control-plane secret (`X-H2C-Provider-Token`).
    #[arg(long)]
    provider_secret_hex: Option<String>,

    /// Public VPN Server IP endpoints hosted on this POP (`<wireguard|ipsec|openvpn>:<ip>:<port>`), repeatable.
    #[arg(long = "advertise-server")]
    advertise_servers: Vec<String>,

    /// Account `OperationalDelegation` CBOR files authorizing this POP, repeatable.
    #[arg(long = "delegation")]
    delegations: Vec<PathBuf>,

    /// UDP bind address for inter-POP post-quantum Cloud VLAN trunks.
    #[arg(long, default_value = "0.0.0.0:51880")]
    trunk_listen: SocketAddr,

    /// Local Unix domain socket path for `libh2c_openvpn_plugin.so` and WireGuard hooks.
    #[arg(long, default_value = "/tmp/h2c-popd.sock")]
    ipc_socket: PathBuf,

    /// Optional path to strongSwan's `charon.vici` Unix socket (e.g. `/var/run/charon.vici`).
    #[arg(long)]
    strongswan_vici: Option<PathBuf>,

    /// Optional upstream/edge BGP-4 peer socket (`<ip>:<port>`, e.g. `192.0.2.1:179`) to emit
    /// Cloud VLAN Server / Proxy prefixes over RFC 4271 / RFC 4760 BGP.
    #[arg(long)]
    bgp_peer: Option<SocketAddr>,

    /// Local BGP Autonomous System Number (supports 2-byte and 4-byte ASNs).
    #[arg(long, default_value_t = 64512)]
    bgp_asn: u32,

    /// BGP Router ID (IPv4) used when `--bgp-peer` or `--print-frr-peer-asn` is set.
    #[arg(long, default_value = "127.0.0.1")]
    bgp_router_id: Ipv4Addr,

    /// IPv4 `NEXT_HOP` advertised in BGP `UPDATE`s for Cloud VLAN Server / Proxy IPv4 prefixes.
    #[arg(long)]
    bgp_ipv4_nexthop: Option<Ipv4Addr>,

    /// Optional IPv6 `MP_REACH_NLRI` next-hop advertised for Cloud VLAN Server / Proxy IPv6 prefixes.
    #[arg(long)]
    bgp_ipv6_nexthop: Option<Ipv6Addr>,

    /// Cloud VLAN Server / Proxy IPv4 or IPv6 CIDR prefixes emitted over BGP (`198.51.100.0/24`, `2001:db8::/48`), repeatable.
    #[arg(long = "bgp-proxy-prefix")]
    bgp_proxy_prefixes: Vec<String>,

    /// Print an FRRouting (`frr.conf`) BGP block for the given remote peer ASN and exit.
    #[arg(long)]
    print_frr_peer_asn: Option<u32>,

    /// Optional inbound MX SMTP listen address (e.g. `0.0.0.0:25`) tunneling opted-in home mail over the Cloud VLAN.
    #[arg(long)]
    mx_listen: Option<SocketAddr>,

    /// Inbound MX Cloud VLAN domain route (`<mail_domain>=<http://vlan_ip:9000>#<mx_token_hex>`), repeatable.
    #[arg(long = "mx-route")]
    mx_routes: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let parsed_bgp_prefixes = cli
        .bgp_proxy_prefixes
        .iter()
        .map(|s| s.parse::<IpCidr>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid --bgp-proxy-prefix: {e}"))?;

    if let Some(peer_asn) = cli.print_frr_peer_asn {
        let peer_addr = cli
            .bgp_peer
            .unwrap_or_else(|| "192.0.2.1:179".parse().expect("valid default"));
        let cfg = BgpSpeakerConfig {
            local_asn: cli.bgp_asn,
            router_id: cli.bgp_router_id,
            peer_addr,
            ipv4_next_hop: cli.bgp_ipv4_nexthop.unwrap_or(cli.bgp_router_id),
            ipv6_next_hop: cli.bgp_ipv6_nexthop,
            hold_time_secs: 90,
            local_pref: Some(200),
            proxy_prefixes: parsed_bgp_prefixes,
        };
        print!("{}", render_frrouting_bgp_config(&cfg, peer_asn));
        return Ok(());
    }

    if cli.generate_pop_key {
        let pop_id = cli
            .pop_id
            .ok_or_else(|| "--pop-id is required with --generate-pop-key".to_string())?;
        let pop = PopOperationalIdentity::generate(&pop_id)
            .map_err(|e| format!("POP keygen failed: {e}"))?;
        let secret_bytes = pop
            .to_secret_cbor()
            .map_err(|e| format!("encode POP secret: {e}"))?;
        if let Some(parent) = cli.pop_key.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&cli.pop_key, secret_bytes)
            .map_err(|e| format!("write {}: {e}", cli.pop_key.display()))?;

        if let Some(pub_path) = &cli.out_public {
            let pub_bytes = to_canonical_cbor(&pop.public_bundle())
                .map_err(|e| format!("encode POP public bundle: {e}"))?;
            std::fs::write(pub_path, pub_bytes)
                .map_err(|e| format!("write {}: {e}", pub_path.display()))?;
        }
        info!(
            pop_id = %pop.pop_id(),
            secret_file = %cli.pop_key.display(),
            "generated POP operational hybrid post-quantum identity"
        );
        return Ok(());
    }

    let raw_key = tokio::fs::read(&cli.pop_key)
        .await
        .map_err(|e| format!("failed to read --pop-key {}: {e}", cli.pop_key.display()))?;
    let pop_identity = PopOperationalIdentity::from_secret_cbor(&raw_key)
        .map_err(|e| format!("invalid POP keyfile: {e}"))?;

    let mut advd_client =
        AdvdClient::new(&cli.advd_url).map_err(|e| format!("invalid --advd-url: {e}"))?;
    if let Some(hex_sec) = &cli.provider_secret_hex {
        let bytes = hex::decode(hex_sec.trim())
            .map_err(|e| format!("invalid --provider-secret-hex: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "--provider-secret-hex must be 32 bytes".to_string())?;
        advd_client = advd_client.with_provider_secret(arr, pop_identity.pop_id().to_string());
    }

    let mut advertised_vpn_servers = Vec::new();
    for spec in &cli.advertise_servers {
        advertised_vpn_servers.push(parse_server_spec(spec)?);
    }

    let (engine, trunk_handle) = CloudVlanPopEngine::start(
        pop_identity,
        advd_client,
        PopEngineConfig {
            provider_id: cli.provider_id.clone(),
            trunk_bind_addr: cli.trunk_listen,
            advertised_vpn_servers,
        },
    )
    .await
    .map_err(|e| format!("failed to start CloudVlanPopEngine: {e}"))?;

    for del_path in &cli.delegations {
        let del_bytes = tokio::fs::read(del_path)
            .await
            .map_err(|e| format!("read delegation {}: {e}", del_path.display()))?;
        let del = OperationalDelegation::from_cbor(&del_bytes)
            .map_err(|e| format!("decode delegation {}: {e}", del_path.display()))?;
        engine
            .install_pop_delegation(del)
            .await
            .map_err(|e| format!("install delegation {}: {e}", del_path.display()))?;
    }

    let bgp_handle = if let Some(peer_addr) = cli.bgp_peer {
        let bgp_cfg = BgpSpeakerConfig {
            local_asn: cli.bgp_asn,
            router_id: cli.bgp_router_id,
            peer_addr,
            ipv4_next_hop: cli.bgp_ipv4_nexthop.unwrap_or(cli.bgp_router_id),
            ipv6_next_hop: cli.bgp_ipv6_nexthop,
            hold_time_secs: 90,
            local_pref: Some(200),
            proxy_prefixes: parsed_bgp_prefixes,
        };
        let (speaker, handle) = BgpProxySpeaker::connect(bgp_cfg)
            .await
            .map_err(|e| format!("failed to establish BGP-4 session with {peer_addr}: {e}"))?;
        engine.attach_bgp_speaker(speaker).await;
        Some(handle)
    } else {
        None
    };

    let ipc_handle = spawn_pop_ipc_server(&cli.ipc_socket, Arc::clone(&engine))
        .map_err(|e| format!("failed to bind IPC socket {}: {e}", cli.ipc_socket.display()))?;

    let vici_handle = cli.strongswan_vici.map(|vici_path| {
        let plugin = Arc::new(IpsecStrongSwanPlugin::new(Arc::clone(&engine)));
        tokio::spawn(async move {
            if let Err(err) = run_strongswan_vici_bridge(&vici_path, plugin).await {
                warn!(%err, "strongSwan VICI bridge exited");
            }
        })
    });

    let mx_handle = if let Some(mx_addr) = cli.mx_listen {
        let relay = PopMxInboundRelay::new();
        for spec in &cli.mx_routes {
            let route = parse_mx_route_spec(spec)?;
            relay.register_domain_route(route).await;
        }
        let (bound_mx, h) = relay
            .spawn_listener(mx_addr)
            .await
            .map_err(|e| format!("failed to bind POP MX relay on {mx_addr}: {e}"))?;
        info!(%bound_mx, "POP Inbound MX-to-Cloud-VLAN SMTP relay listening");
        Some(h)
    } else {
        None
    };

    info!(
        provider_id = %engine.provider_id(),
        pop_id = %engine.pop_id(),
        trunk_listen = %engine.trunk_listen_addr(),
        ipc_socket = %cli.ipc_socket.display(),
        "h2c-popd running"
    );

    let _ = tokio::signal::ctrl_c().await;
    ipc_handle.abort();
    trunk_handle.abort();
    if let Some(h) = vici_handle {
        h.abort();
    }
    if let Some(h) = bgp_handle {
        h.abort();
    }
    if let Some(h) = mx_handle {
        h.abort();
    }
    let _ = std::fs::remove_file(&cli.ipc_socket);
    Ok(())
}

fn parse_server_spec(spec: &str) -> Result<AdvertisedVpnServer, String> {
    let (proto_str, addr_str) = spec.split_once(':').ok_or_else(|| {
        format!("expected `<wireguard|ipsec|openvpn>:<ip>:<port>`, got `{spec}`")
    })?;
    let transport = match proto_str.trim().to_ascii_lowercase().as_str() {
        "wireguard" | "wg" => VpnTransport::WireGuard,
        "ipsec" | "ikev2" => VpnTransport::IpsecIkev2,
        "openvpn" | "ovpn" => VpnTransport::OpenVpn,
        other => return Err(format!("unknown VPN transport `{other}` in `{spec}`")),
    };
    let sock: SocketAddr = addr_str
        .parse()
        .map_err(|e| format!("invalid `<ip>:<port>` `{addr_str}`: {e}"))?;
    Ok(AdvertisedVpnServer {
        server_ip: sock.ip(),
        port: sock.port(),
        transport,
        server_public_id: None,
        region: None,
    })
}

fn parse_mx_route_spec(spec: &str) -> Result<MxCloudVlanRoute, String> {
    let (domain, rest) = spec.split_once('=').ok_or_else(|| {
        format!("expected `<domain>=<http://vlan_ip:9000>#<token_hex>`, got `{spec}`")
    })?;
    let (url, token) = rest.split_once('#').ok_or_else(|| {
        format!("expected `<http://vlan_ip:9000>#<token_hex>` after `=`, got `{rest}`")
    })?;
    Ok(MxCloudVlanRoute {
        mail_domain: domain.trim().to_string(),
        home_vlan_http_url: url.trim().to_string(),
        mx_relay_token_hex: token.trim().to_string(),
    })
}
