//! `h2c-homed` — Easy-Install 24/7 Home PC & H2C-Enabled Router Daemon (with `:9801` Web Panel).

#![forbid(unsafe_code)]

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use clap::{Parser, ValueEnum};
use h2c_core::{FamilyRole, H2cDomain, IpCidr, RootIdentity};
use h2c_homed::{
    discovery::{HairpinNetworkConfig, spawn_home_dns_sd_server},
    firewall::FeaturePortMap,
    mail::{spawn_imap_server, spawn_smtp_submission_server},
    nfs::PlainIpNfsServer,
    panel::spawn_admin_panel_server,
    server::{HomeServerNode, spawn_http_h2c_server, spawn_https_tls_server},
    usb::{AttachUsbVolumeRequest, UsbVolumeRole},
    vpn_uplink::{PlatformVpnMode, VpnUplinkConfig},
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PlatformModeArg {
    /// Standalone 24/7 PC or Home-Lab server: `:9801` panel edits VPN server settings directly.
    Homelab,
    /// Built-in H2C Router: mainboard HTTPS/NVRAM manages WAN/VPN; `:9801` shows read-only VPN telemetry.
    RouterNvram,
}

#[derive(Debug, Parser)]
#[command(name = "h2c-homed", version, about)]
struct Cli {
    /// Home `#domain` (e.g. `#my-home`).
    #[arg(long, env = "H2C_HOME_DOMAIN", default_value = "#my-home")]
    domain: String,

    /// Hardware deployment mode (`homelab` vs `router-nvram` for OEM H2C-enabled routers).
    #[arg(long, value_enum, env = "H2C_PLATFORM_MODE", default_value_t = PlatformModeArg::Homelab)]
    platform_mode: PlatformModeArg,

    /// OEM Router manufacturer name (used when `--platform-mode router-nvram`).
    #[arg(long, env = "H2C_OEM_VENDOR", default_value = "OpenH2C Reference Router")]
    oem_vendor: String,

    /// OEM Router hardware model (used when `--platform-mode router-nvram`).
    #[arg(long, env = "H2C_OEM_MODEL", default_value = "H2C-AX6000")]
    oem_model: String,

    /// Mainboard Router HTTPS WAN/VPN settings URL linked from `:9801` in `router-nvram` mode.
    #[arg(long, env = "H2C_OEM_ROUTER_UI_URL", default_value = "https://10.0.0.1")]
    oem_router_ui_url: String,

    /// Optional NVRAM JSON bridge file written by OEM router firmware (`/run/h2c/oem-vpn-status.json`).
    #[arg(long, env = "H2C_OEM_NVRAM_STATUS_FILE")]
    oem_nvram_status_file: Option<PathBuf>,

    /// Path to `#my-home`'s `RootIdentity` secret keyfile (auto-generated on first boot if missing!).
    #[arg(long, env = "H2C_HOME_ROOT_KEY", default_value = "./h2c-home-root.key")]
    root_key: PathBuf,

    /// Root data directory for unified POSIX/S3/WebDAV/NFS storage, snapshots, mail, and SQLite DBs.
    #[arg(long, env = "H2C_HOME_DATA_DIR", default_value = "./h2c-home-data")]
    data_dir: PathBuf,

    /// Local LAN IPv4 address of this 24/7 home PC or H2C router (e.g. `10.0.0.1` or `192.168.1.10`).
    #[arg(long, env = "H2C_LAN_IPV4", default_value = "10.0.0.1")]
    lan_ipv4: Ipv4Addr,

    /// Home LAN CIDR triggering wire-speed LAN hairpinning in split-horizon DNS.
    #[arg(long, env = "H2C_LAN_CIDR", default_value = "10.0.0.0/24")]
    lan_cidr: String,

    /// Cloud VLAN IPv4 address of this home gateway (`10.x.y.1`).
    #[arg(long, env = "H2C_CLOUD_VLAN_IPV4", default_value = "10.200.42.1")]
    cloud_vlan_ipv4: Ipv4Addr,

    /// Accredited H2C VPN provider server hostname injected into 1-tap `.mobileconfig` profiles.
    #[arg(long, env = "H2C_VPN_SERVER_HOST", default_value = "vpn.provider.openh2c.org")]
    vpn_server_host: String,

    /// Optional `ca.openh2c.org` URL to automatically obtain a zero-knowledge `*.<vlan>.home.arpa` TLS cert.
    #[arg(long, env = "OPENH2C_CA_URL")]
    openh2c_ca_url: Option<String>,

    /// Local Router / Home-Lab Admin Web Portal listen address (e.g. `http://10.0.0.1:9801`).
    #[arg(long, env = "H2C_PANEL_LISTEN", default_value = "0.0.0.0:9801")]
    panel_listen: SocketAddr,

    /// Plain-IP `h2c://` HTTP listen address (for Cloud VLAN / LAN access).
    #[arg(long, default_value = "0.0.0.0:9000")]
    http_listen: SocketAddr,

    /// Dual-CA TLS 1.3 `https://` (`s3.home.arpa` & `s3.<vlan>.home.arpa`) + `h2cs://` listen address.
    #[arg(long, default_value = "0.0.0.0:9443")]
    https_listen: SocketAddr,

    /// Plain-IP ONC-RPC NFSv3 listen address (`nfs.home.arpa:2049`, default-deny gated by firewall).
    #[arg(long, default_value = "0.0.0.0:2049")]
    nfs_listen: SocketAddr,

    /// Opt-In MS-RDPBCGR Remote Desktop Broker listen address (`rdp.home.arpa:3389`, default-deny gated).
    #[arg(long, default_value = "0.0.0.0:3389")]
    rdp_listen: SocketAddr,

    /// Plain-IP Cloud VLAN IMAP4rev1 Mail Vault listen address (`mail.home.arpa`).
    #[arg(long, default_value = "0.0.0.0:9143")]
    imap_listen: SocketAddr,

    /// Plain-IP Cloud VLAN ESMTP Submission listen address (`mail.home.arpa:9587`, default-deny gated).
    #[arg(long, default_value = "0.0.0.0:9587")]
    smtp_listen: SocketAddr,

    /// Unicast Wide-Area DNS-SD & Split-Horizon `home.arpa.` DNS listen address.
    #[arg(long, default_value = "0.0.0.0:5354")]
    dns_sd_listen: SocketAddr,

    /// Apply the compiled default-deny `nftables` ruleset directly to the Linux kernel on startup.
    #[arg(long, default_value_t = false)]
    apply_nftables: bool,

    /// Generate a fresh `--root-key` backed by a 24-word recovery mnemonic (printed once on first boot).
    #[arg(long, default_value_t = false)]
    generate_with_mnemonic: bool,

    /// Deterministically recover `--root-key` from a 24-word recovery mnemonic phrase.
    #[arg(long)]
    recover_mnemonic: Option<String>,

    /// Optional initial ParentAdmin username to enroll on first startup (otherwise configured at `:9801`).
    #[arg(long)]
    bootstrap_admin: Option<String>,

    /// Optional external USB mount directory to attach on startup as `ExtensionAndBackup`.
    #[arg(long)]
    usb_mount: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,h2c_homed=debug")),
        )
        .init();

    let cli = Cli::parse();
    let domain = H2cDomain::parse_normalized(&cli.domain)?;
    let lan_cidr: IpCidr = cli.lan_cidr.parse()?;

    let home_root = if let Some(phrase) = &cli.recover_mnemonic {
        if let Some(parent) = cli.root_key.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let recovered = RootIdentity::from_mnemonic_phrase(phrase)?;
        tokio::fs::write(&cli.root_key, recovered.to_secret_cbor()?).await?;
        info!(
            path = %cli.root_key.display(),
            vlan_id = %recovered.vlan_id(),
            "deterministically recovered Home RootIdentity from 24-word mnemonic"
        );
        recovered
    } else if tokio::fs::try_exists(&cli.root_key).await.unwrap_or(false) {
        let bytes = tokio::fs::read(&cli.root_key).await?;
        RootIdentity::from_secret_cbor(&bytes)?
    } else {
        if let Some(parent) = cli.root_key.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let generated = if cli.generate_with_mnemonic {
            let (root, mnemonic) = RootIdentity::generate_with_mnemonic()?;
            println!("=== OPENH2C 24-WORD ZERO-KNOWLEDGE RECOVERY PHRASE (WRITE DOWN OFFLINE!) ===");
            println!("{}", mnemonic.phrase());
            println!("============================================================================");
            root
        } else {
            RootIdentity::generate()?
        };
        tokio::fs::write(&cli.root_key, generated.to_secret_cbor()?).await?;
        info!(
            path = %cli.root_key.display(),
            vlan_id = %generated.vlan_id(),
            "generated fresh post-quantum Home RootIdentity"
        );
        generated
    };

    let ports = FeaturePortMap {
        object_storage_http_port: cli.http_listen.port(),
        object_storage_tls_port: cli.https_listen.port(),
        nfs_tcp_port: cli.nfs_listen.port(),
        database_port: cli.https_listen.port(),
        rdp_port: cli.rdp_listen.port(),
        mail_imap_port: cli.imap_listen.port(),
        mail_smtp_port: cli.smtp_listen.port(),
        buddy_backup_port: cli.https_listen.port(),
    };

    let vpn_mode = match cli.platform_mode {
        PlatformModeArg::Homelab => PlatformVpnMode::HomeLabSelfManaged {
            config_persist_path: cli.data_dir.join("homelab-vpn-uplink.json"),
        },
        PlatformModeArg::RouterNvram => PlatformVpnMode::RouterFirmwareManaged {
            oem_vendor: cli.oem_vendor,
            oem_model: cli.oem_model,
            oem_router_ui_url: cli.oem_router_ui_url,
            nvram_status_path: cli.oem_nvram_status_file,
        },
    };
    let initial_vpn = VpnUplinkConfig {
        server_host: cli.vpn_server_host.clone(),
        ..VpnUplinkConfig::default()
    };

    let node = HomeServerNode::initialize_with_vpn_mode(
        &cli.data_dir,
        domain.clone(),
        home_root,
        cli.lan_ipv4,
        cli.cloud_vlan_ipv4,
        cli.vpn_server_host,
        ports,
        vpn_mode,
        initial_vpn,
    )
    .await?;

    if let Some(ca_url) = &cli.openh2c_ca_url {
        let cert = node.enroll_with_openh2c_global_ca(ca_url).await?;
        info!(
            sans = ?cert.dns_sans,
            "enrolled zero-knowledge VlanId-scoped TLS certificate with ca.openh2c.org"
        );
    }

    if let Some(admin_id) = &cli.bootstrap_admin {
        let m = node
            .enroll_family_member(admin_id, admin_id, FamilyRole::ParentAdmin, None)
            .await?;
        info!(
            member = %m.member_id,
            s3_access_key = %m.s3_access_key,
            nfs_uid = m.nfs_uid,
            "bootstrapped ParentAdmin family member account"
        );
    }

    if let Some(usb_path) = cli.usb_mount {
        let vol = node
            .storage
            .attach_usb_volume(AttachUsbVolumeRequest {
                volume_id: "usb-main-addon".to_string(),
                label: "External USB Storage & Backup".to_string(),
                mount_path: usb_path,
                role: UsbVolumeRole::ExtensionAndBackup,
                pinned_collections: Vec::new(),
                quota_bytes: None,
            })
            .await?;
        info!(
            volume_id = %vol.volume_id,
            mount = %vol.mount_path.display(),
            "attached external USB storage & backup drive"
        );
    }

    let (panel_addr, _hp) = spawn_admin_panel_server(Arc::clone(&node), cli.panel_listen).await?;
    let (http_addr, _h1) = spawn_http_h2c_server(Arc::clone(&node), cli.http_listen).await?;
    let (https_addr, _h2) = spawn_https_tls_server(Arc::clone(&node), cli.https_listen).await?;
    let nfs_srv = PlainIpNfsServer::new(
        Arc::clone(&node.accounts),
        Arc::clone(&node.firewall),
        Arc::clone(&node.storage),
    )
    .await;
    let (nfs_addr, _h3) = nfs_srv.spawn_tcp_listener(cli.nfs_listen).await?;
    let (rdp_addr, _h4) = node.rdp.spawn_rdp_gateway(cli.rdp_listen).await?;
    let (imap_addr, _h5) = spawn_imap_server(
        cli.imap_listen,
        Arc::clone(&node.accounts),
        Arc::clone(&node.storage),
    )
    .await?;
    let (smtp_addr, _h5_smtp) = spawn_smtp_submission_server(
        cli.smtp_listen,
        Arc::clone(&node.storage),
        Arc::clone(&node.accounts),
        Arc::clone(&node.firewall),
        Arc::clone(&node.mail_relay),
    )
    .await?;
    if cli.apply_nftables {
        let nft_res = node
            .firewall
            .apply_linux_nftables(cli.dns_sd_listen.port(), Some(cli.panel_listen.port()), false)
            .await;
        info!(
            applied = nft_res.applied_to_kernel,
            msg = %nft_res.status_message,
            "startup Linux kernel nftables firewall check"
        );
    }
    let (dns_addr, _h6) = spawn_home_dns_sd_server(
        cli.dns_sd_listen,
        HairpinNetworkConfig {
            vlan_id: *node.home_root.vlan_id(),
            home_lan_cidrs: vec![lan_cidr],
            lan_ipv4: cli.lan_ipv4,
            cloud_vlan_ipv4: cli.cloud_vlan_ipv4,
            cloud_vlan_ipv6: node.home_root.ipv6_prefix().gateway_addr(),
            ports,
        },
        Arc::clone(&node.firewall),
    )
    .await?;

    info!(
        %domain,
        %panel_addr,
        %http_addr,
        %https_addr,
        %nfs_addr,
        %rdp_addr,
        %imap_addr,
        %smtp_addr,
        %dns_addr,
        "h2c-homed running — open http://{} to manage services, firewall, family, USB & VPN",
        panel_addr
    );

    let _ = tokio::signal::ctrl_c().await;
    info!("shutting down h2c-homed");
    Ok(())
}
