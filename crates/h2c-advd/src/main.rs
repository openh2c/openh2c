//! CLI entrypoint for the `h2c-advd` H2C Cloud VLAN Route Advertisement & Federation Server.

#![forbid(unsafe_code)]

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use clap::Parser;
use h2c_advd::{AdvdNode, ProviderAuthPolicy, RouteStore, StoreConfig, build_router, spawn_dns_server};
use h2c_core::{AdvertisedVpnServer, VpnTransport};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// H2C BGP/DNS-Like Cloud VLAN Route Advertisement & Federation Server (`h2c-advd`).
#[derive(Debug, Parser)]
#[command(name = "h2c-advd", version, about)]
struct Cli {
    /// Socket address to listen on for POP plugin, `h2c-admin`, commercial app search, and federation requests.
    #[arg(long, default_value = "0.0.0.0:8472")]
    listen: SocketAddr,

    /// Optional UDP+TCP DNS listen address (e.g. `0.0.0.0:53` or `0.0.0.0:5353`) serving RFC 1035
    /// H2C Root Zone `NS`/`TXT` delegations and Provider Authoritative `A`/`AAAA`/`SVCB` records for `#*`.
    #[arg(long)]
    dns_listen: Option<SocketAddr>,

    /// Unique provider / node identifier advertised in BGP-like `as_path` vectors.
    #[arg(long, default_value = "as64512.adv-default")]
    provider_id: String,

    /// VPN Server IP endpoints to pre-seed in this provider's advertisement list
    /// (`<transport>:<ip>:<port>`, e.g. `wireguard:198.51.100.10:51820` or `ipsec:203.0.113.5:4500`), repeatable.
    #[arg(long = "server-endpoint")]
    server_endpoints: Vec<String>,

    /// Peering `h2c-advd` base URLs (`http://...` or `https://...`), repeatable.
    #[arg(long = "peer")]
    peers: Vec<String>,

    /// Optional CBOR snapshot file path to persist server IPs, Cloud VLANs, memberships, POP routes, and peers.
    #[arg(long)]
    state_file: Option<PathBuf>,

    /// Optional 64-character hex shared secret requiring `X-H2C-Provider-Token` on control-plane mutations.
    #[arg(long)]
    provider_secret_hex: Option<String>,

    /// Maximum allowed POP route validity TTL in seconds.
    #[arg(long, default_value_t = 7200)]
    max_ttl_secs: u64,

    /// Allowed positive clock skew in seconds on `issued_at_unix`.
    #[arg(long, default_value_t = 60)]
    clock_skew_secs: u64,

    /// Minimum global revocation epoch accepted by this advertisement server.
    #[arg(long, default_value_t = 0)]
    min_epoch: u64,

    /// Interval in seconds between background expired-route garbage collection sweeps.
    #[arg(long, default_value_t = 30)]
    reap_interval_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let auth_policy = match &cli.provider_secret_hex {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str.trim()).map_err(|e| {
                format!("--provider-secret-hex must be valid hex (64 hex chars / 32 bytes): {e}")
            })?;
            let shared_secret: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "--provider-secret-hex must decode to exactly 32 bytes".to_string())?;
            ProviderAuthPolicy::RequireToken { shared_secret }
        }
        None => ProviderAuthPolicy::Open,
    };

    let store_cfg = StoreConfig {
        provider_id: cli.provider_id.clone(),
        max_ttl_secs: cli.max_ttl_secs,
        clock_skew_secs: cli.clock_skew_secs,
        min_epoch: cli.min_epoch,
        state_file: cli.state_file,
    };

    let store = RouteStore::open(store_cfg, cli.peers)
        .await
        .map_err(|e| format!("failed to initialize RouteStore: {e}"))?;

    for spec in &cli.server_endpoints {
        let srv = parse_server_endpoint_spec(spec)?;
        store
            .add_provider_server(srv)
            .await
            .map_err(|e| format!("invalid --server-endpoint `{spec}`: {e}"))?;
    }

    let node = AdvdNode::new(store, auth_policy).map_err(|e| format!("failed to init node: {e}"))?;
    let reaper_handle = node.spawn_reaper(Duration::from_secs(cli.reap_interval_secs.max(1)));

    let dns_handles = if let Some(dns_bind) = cli.dns_listen {
        let (bound_dns, udp_h, tcp_h) = spawn_dns_server(std::sync::Arc::clone(&node), dns_bind)
            .await
            .map_err(|e| format!("failed to bind DNS listener {dns_bind}: {e}"))?;
        info!(
            provider_id = %cli.provider_id,
            dns_listen = %bound_dns,
            "h2c-advd serving native UDP+TCP DNS for extensionless #domain names"
        );
        Some((udp_h, tcp_h))
    } else {
        None
    };

    let listener = TcpListener::bind(cli.listen)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cli.listen))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query local_addr: {e}"))?;

    info!(
        provider_id = %cli.provider_id,
        listen = %local_addr,
        require_provider_token = node.auth_policy.requires_token(),
        "h2c-advd listening for H2C POP advertisements and commercial app domain searches"
    );

    let router = build_router(std::sync::Arc::clone(&node));

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("HTTP server error: {e}"))?;

    reaper_handle.abort();
    if let Some((udp_h, tcp_h)) = dns_handles {
        udp_h.abort();
        tcp_h.abort();
    }
    if let Err(err) = node.store.persist_if_configured().await {
        warn!(%err, "failed to write final state snapshot during shutdown");
    }
    info!("h2c-advd shut down cleanly");
    Ok(())
}

fn parse_server_endpoint_spec(spec: &str) -> Result<AdvertisedVpnServer, String> {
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

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
