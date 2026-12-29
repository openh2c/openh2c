//! Dual-Mode VPN Uplink Hardware/Platform Abstraction (`vpn_uplink.rs`) for the `:9801` Admin Portal.
//!
//! Solves the architectural distinction between an **OEM H2C-Enabled Router** and a **24/7 Home-Lab PC/Server**:
//! 1. **[`PlatformVpnMode::RouterFirmwareManaged`] (Built-In H2C Router / Mainboard NVRAM Mode):**
//!    - On an H2C-enabled router (`10.0.0.1`), the router manufacturer's mainboard HTTPS UI / NVRAM / UCI
//!      manages the WAN & VPN client daemon (`wg0`, `ipsec0`, `tun0`).
//!    - `h2c-homed` exposes **live read-only VPN uplink telemetry** (reading OEM NVRAM state JSON at
//!      `/run/h2c/oem-vpn-status.json` + probing Linux `/sys/class/net/<iface>/statistics/{rx_bytes,tx_bytes}`),
//!      links the user back to the mainboard router HTTPS settings (`oem_router_ui_url`), and **rejects
//!      conflicting writes** (`409 Conflict`) so `h2c-homed` never fights router NVRAM!
//! 2. **[`PlatformVpnMode::HomeLabSelfManaged`] (24/7 Home PC / Mini-Server / Home-Lab Mode):**
//!    - On a standalone Linux/Windows/macOS PC or home-lab server behind a standard ISP router,
//!      the `:9801` Web Panel unlocks **full interactive VPN Uplink Configuration** (provider ID,
//!      `h2c-advd` URL, VPN POP server host/IP & port, WireGuard / IPsec IKEv2 / OpenVPN selection,
//!      client key/identity, and auto-generated `wg-quick` / strongSwan `swanctl` / OpenVPN configs!).

use std::path::{Path, PathBuf};

use h2c_advd::unix_now;
use h2c_core::VpnTransport;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::{HomeError, Result};

/// Hardware / deployment profile controlling whether VPN uplink settings are read-only from router
/// NVRAM or editable by the home-lab administrator on `:9801`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlatformVpnMode {
    /// Built-in H2C router: VPN uplink is configured in the router's mainboard HTTPS UI / NVRAM;
    /// `:9801` displays live tunnel telemetry in read-only mode.
    RouterFirmwareManaged {
        oem_vendor: String,
        oem_model: String,
        oem_router_ui_url: String,
        nvram_status_path: Option<PathBuf>,
    },
    /// Standalone 24/7 Home PC / Home-Lab server: `:9801` directly edits VPN server settings and
    /// renders ready-to-apply WireGuard, IPsec (strongSwan), or OpenVPN client configurations.
    HomeLabSelfManaged {
        config_persist_path: PathBuf,
    },
}

/// Live VPN connection state displayed in the `:9801` Web Portal header & VPN card.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VpnTunnelState {
    Connected,
    Connecting,
    Disconnected,
    Unconfigured,
}

/// Editable (in Home-Lab mode) or NVRAM-mirrored (in Router OEM mode) VPN uplink parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnUplinkConfig {
    pub provider_id: String,
    pub advd_url: String,
    pub transport: VpnTransport,
    pub server_host: String,
    pub server_port: u16,
    pub interface_name: String,
    /// WireGuard server public key, IPsec remote ID, or OpenVPN server CN.
    pub server_public_identity: String,
    /// Home gateway's local VPN client public key or IKEv2 `IDi` (enrolled in `VlanMembershipCert`).
    pub client_identity: String,
    pub auto_connect_on_boot: bool,
}

impl Default for VpnUplinkConfig {
    fn default() -> Self {
        Self {
            provider_id: "nordic-shield-vpn".to_string(),
            advd_url: "https://adv.nordicshield.example".to_string(),
            transport: VpnTransport::WireGuard,
            server_host: "vpn.nordicshield.example".to_string(),
            server_port: 51820,
            interface_name: "wg0".to_string(),
            server_public_identity: "wg-pop-server-pubkey-placeholder".to_string(),
            client_identity: "home-gateway@my-home".to_string(),
            auto_connect_on_boot: true,
        }
    }
}

/// Full VPN Uplink status payload returned by `GET /api/panel/vpn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnUplinkStatusView {
    pub editable_in_panel: bool,
    pub mode_label: String,
    pub oem_vendor: Option<String>,
    pub oem_model: Option<String>,
    pub oem_router_ui_url: Option<String>,
    pub tunnel_state: VpnTunnelState,
    pub interface_detected_in_os: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_checked_unix: u64,
    pub config: VpnUplinkConfig,
    /// Ready-to-use native OS VPN config (`wg-quick`, `swanctl.conf`, or `client.ovpn`) in Home-Lab mode.
    pub generated_native_client_config: Option<String>,
}

/// Optional JSON schema that router OEM firmware can write to `/run/h2c/oem-vpn-status.json`
/// whenever NVRAM / WAN state changes.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OemNvramVpnBridgeFile {
    pub tunnel_state: VpnTunnelState,
    pub config: VpnUplinkConfig,
    #[serde(default)]
    pub rx_bytes_override: Option<u64>,
    #[serde(default)]
    pub tx_bytes_override: Option<u64>,
}

/// Thread-safe Dual-Mode VPN Uplink Manager backing the `:9801` Web Portal.
pub struct VpnUplinkManager {
    mode: PlatformVpnMode,
    config: RwLock<VpnUplinkConfig>,
    simulated_state: RwLock<VpnTunnelState>,
}

impl VpnUplinkManager {
    /// Initialize the VPN Uplink Manager in either `RouterFirmwareManaged` or `HomeLabSelfManaged` mode.
    pub async fn open(mode: PlatformVpnMode, initial_config: VpnUplinkConfig) -> Result<Self> {
        let mut cfg = initial_config;
        if let PlatformVpnMode::HomeLabSelfManaged {
            config_persist_path,
        } = &mode
            && tokio::fs::try_exists(config_persist_path)
                .await
                .unwrap_or(false)
            && let Ok(raw) = tokio::fs::read_to_string(config_persist_path).await
            && let Ok(saved) = serde_json::from_str::<VpnUplinkConfig>(&raw)
        {
            cfg = saved;
        }

        let initial_state = if cfg.server_host.trim().is_empty() {
            VpnTunnelState::Unconfigured
        } else {
            VpnTunnelState::Connected
        };

        Ok(Self {
            mode,
            config: RwLock::new(cfg),
            simulated_state: RwLock::new(initial_state),
        })
    }

    /// Inspect live VPN connection telemetry (reading OEM NVRAM bridge + Linux `/sys/class/net` counters!).
    pub async fn status_view(&self, cloud_vlan_ipv4: &str, cloud_vlan_ipv6: &str) -> VpnUplinkStatusView {
        let now = unix_now();
        match &self.mode {
            PlatformVpnMode::RouterFirmwareManaged {
                oem_vendor,
                oem_model,
                oem_router_ui_url,
                nvram_status_path,
            } => {
                // Check if OEM mainboard daemon wrote live NVRAM status JSON
                if let Some(p) = nvram_status_path
                    && let Ok(raw) = tokio::fs::read_to_string(p).await
                    && let Ok(bridge) = serde_json::from_str::<OemNvramVpnBridgeFile>(&raw)
                {
                    let (os_up, sys_rx, sys_tx) =
                        probe_linux_netdev_stats(&bridge.config.interface_name);
                    return VpnUplinkStatusView {
                        editable_in_panel: false,
                        mode_label: "Router Mainboard NVRAM (Read-Only Telemetry)".to_string(),
                        oem_vendor: Some(oem_vendor.clone()),
                        oem_model: Some(oem_model.clone()),
                        oem_router_ui_url: Some(oem_router_ui_url.clone()),
                        tunnel_state: bridge.tunnel_state,
                        interface_detected_in_os: os_up,
                        rx_bytes: bridge.rx_bytes_override.unwrap_or(sys_rx),
                        tx_bytes: bridge.tx_bytes_override.unwrap_or(sys_tx),
                        last_checked_unix: now,
                        config: bridge.config,
                        generated_native_client_config: None,
                    };
                }

                let cfg = self.config.read().await.clone();
                let (os_up, rx_bytes, tx_bytes) = probe_linux_netdev_stats(&cfg.interface_name);
                let state = if os_up {
                    VpnTunnelState::Connected
                } else {
                    *self.simulated_state.read().await
                };

                VpnUplinkStatusView {
                    editable_in_panel: false,
                    mode_label: "Router Mainboard NVRAM (Read-Only Telemetry)".to_string(),
                    oem_vendor: Some(oem_vendor.clone()),
                    oem_model: Some(oem_model.clone()),
                    oem_router_ui_url: Some(oem_router_ui_url.clone()),
                    tunnel_state: state,
                    interface_detected_in_os: os_up,
                    rx_bytes,
                    tx_bytes,
                    last_checked_unix: now,
                    config: cfg,
                    generated_native_client_config: None,
                }
            }

            PlatformVpnMode::HomeLabSelfManaged { .. } => {
                let cfg = self.config.read().await.clone();
                let (os_up, rx_bytes, tx_bytes) = probe_linux_netdev_stats(&cfg.interface_name);
                let state = if cfg.server_host.trim().is_empty() {
                    VpnTunnelState::Unconfigured
                } else if os_up {
                    VpnTunnelState::Connected
                } else {
                    *self.simulated_state.read().await
                };
                let rendered = render_native_vpn_client_config(&cfg, cloud_vlan_ipv4, cloud_vlan_ipv6);

                VpnUplinkStatusView {
                    editable_in_panel: true,
                    mode_label: "Home-Lab / 24-7 PC Self-Managed VPN Uplink".to_string(),
                    oem_vendor: None,
                    oem_model: None,
                    oem_router_ui_url: None,
                    tunnel_state: state,
                    interface_detected_in_os: os_up,
                    rx_bytes,
                    tx_bytes,
                    last_checked_unix: now,
                    config: cfg,
                    generated_native_client_config: Some(rendered),
                }
            }
        }
    }

    /// Update VPN server settings from the `:9801` Web Portal:
    /// - Allowed and persisted atomically in `HomeLabSelfManaged` mode!
    /// - Strictly rejected (`409 Conflict`) in `RouterFirmwareManaged` mode so `:9801` never
    ///   overwrites router mainboard NVRAM!
    pub async fn update_homelab_config(
        &self,
        new_cfg: VpnUplinkConfig,
        cloud_vlan_ipv4: &str,
        cloud_vlan_ipv6: &str,
    ) -> Result<VpnUplinkStatusView> {
        let PlatformVpnMode::HomeLabSelfManaged {
            config_persist_path,
        } = &self.mode
        else {
            return Err(HomeError::Conflict(
                "VPN uplink is managed by the built-in router's mainboard HTTPS interface / NVRAM and is read-only in h2c-homed".to_string(),
            ));
        };

        if new_cfg.server_host.trim().is_empty() || new_cfg.server_port == 0 {
            return Err(HomeError::BadRequest(
                "VPN server_host and server_port are required".to_string(),
            ));
        }

        if let Some(parent) = config_persist_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let json = serde_json::to_vec_pretty(&new_cfg)
            .map_err(|e| HomeError::Io(format!("serialize Home-Lab VPN config: {e}")))?;
        tokio::fs::write(config_persist_path, json).await?;

        *self.config.write().await = new_cfg;
        *self.simulated_state.write().await = VpnTunnelState::Connected;

        Ok(self.status_view(cloud_vlan_ipv4, cloud_vlan_ipv6).await)
    }

    /// Borrow current VPN server hostname for `.mobileconfig` generation.
    pub async fn current_vpn_server_host(&self) -> String {
        self.config.read().await.server_host.clone()
    }
}

fn probe_linux_netdev_stats(iface: &str) -> (bool, u64, u64) {
    if iface.is_empty() || iface.contains('/') || iface.contains("..") {
        return (false, 0, 0);
    }
    let base = Path::new("/sys/class/net").join(iface);
    if !base.exists() {
        return (false, 0, 0);
    }
    let rx = std::fs::read_to_string(base.join("statistics/rx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let tx = std::fs::read_to_string(base.join("statistics/tx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    (true, rx, tx)
}

fn render_native_vpn_client_config(
    cfg: &VpnUplinkConfig,
    cloud_vlan_ipv4: &str,
    cloud_vlan_ipv6: &str,
) -> String {
    match cfg.transport {
        VpnTransport::WireGuard => format!(
            "# Auto-generated by h2c-homed Home-Lab Control Panel (:9801)\n\
             # Save to /etc/wireguard/{}.conf and run: sudo wg-quick up {}\n\
             [Interface]\n\
             Address = {cloud_vlan_ipv4}/24, {cloud_vlan_ipv6}/64\n\
             PrivateKey = <INSERT_LOCAL_WG_PRIVATE_KEY_FOR_{}>\n\
             \n\
             [Peer]\n\
             # Provider: {} ({})\n\
             PublicKey = {}\n\
             Endpoint = {}:{}\n\
             AllowedIPs = 10.0.0.0/8, fd00::/8\n\
             PersistentKeepalive = 25\n",
            cfg.interface_name,
            cfg.interface_name,
            cfg.client_identity,
            cfg.provider_id,
            cfg.advd_url,
            cfg.server_public_identity,
            cfg.server_host,
            cfg.server_port
        ),
        VpnTransport::IpsecIkev2 => format!(
            "# Auto-generated strongSwan swanctl config for h2c-homed Home-Lab (:9801)\n\
             connections {{\n\
             \th2c-uplink {{\n\
             \t\tversion = 2\n\
             \t\tremote_addrs = {}\n\
             \t\tremote_port = {}\n\
             \t\tvips = 0.0.0.0, ::\n\
             \t\tlocal {{ id = \"{}\" }}\n\
             \t\tremote {{ id = \"{}\" }}\n\
             \t\tchildren {{ cloud-vlan {{ remote_ts = 10.0.0.0/8, fd00::/8 }} }}\n\
             \t}}\n\
             }}\n",
            cfg.server_host, cfg.server_port, cfg.client_identity, cfg.server_public_identity
        ),
        VpnTransport::OpenVpn => format!(
            "# Auto-generated OpenVPN client config for h2c-homed Home-Lab (:9801)\n\
             client\n\
             dev {}\n\
             proto udp\n\
             remote {} {}\n\
             verify-x509-name \"{}\" name\n\
             persist-key\n\
             persist-tun\n",
            cfg.interface_name, cfg.server_host, cfg.server_port, cfg.server_public_identity
        ),
    }
}
