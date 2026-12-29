//! Live Linux Kernel Data-Plane Attachment (`kernel_dataplane.rs`).
//!
//! Bridges `CloudVlanPopEngine` to the Linux networking stack (`iproute2` VRFs/TUNs, `wg`
//! WireGuard netlink CLI, `nftables` per-VLAN L3/L4 `CapabilityRule` chains, and live async L3
//! packet I/O streams) while maintaining `#![forbid(unsafe_code)]`.

use std::{process::Stdio, sync::Arc};

use h2c_core::{
    CapabilityRule, IpCidr, RDP_DEFAULT_PORT, TransportProto, VpnPeerIdentity,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    engine::{CloudVlanPopEngine, PeerSessionConfig},
    error::{PluginError, Result},
};

/// Report produced when synchronizing a Cloud VLAN VRF, WireGuard peer, or `nftables` policy into the Linux kernel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelDataplaneSyncReport {
    pub dry_run_only: bool,
    pub commands_planned: Vec<String>,
    pub nftables_script: String,
    pub applied_to_kernel: bool,
    pub status_message: String,
}

/// Plan and optionally execute (`ip`, `wg`, `nft`) Linux kernel VRF, tunnel interface, route,
/// WireGuard peer, and `nftables` capability rules for a connected Cloud VLAN peer session.
pub async fn sync_peer_to_linux_kernel(
    session: &PeerSessionConfig,
    peer_id: &VpnPeerIdentity,
    wg_interface: Option<&str>,
    capabilities: &[CapabilityRule],
    dry_run_only: bool,
) -> KernelDataplaneSyncReport {
    let vrf = &session.vrf_interface;
    let table = session.vrf_table_id;

    let mut cmds = vec![
        format!("ip link add dev {vrf} type vrf table {table}"),
        format!("ip link set dev {vrf} up"),
    ];

    if let (Some(wg_dev), VpnPeerIdentity::WireGuard { public_key }) = (wg_interface, peer_id) {
        use base64::prelude::*;
        let wg_pk_b64 = BASE64_STANDARD.encode(public_key);
        let mut allowed = vec![
            format!("{}/32", session.assigned_ipv4),
            format!("{}/128", session.assigned_ipv6),
        ];
        for ir in &session.peer_iroutes {
            allowed.push(ir.to_string());
        }
        cmds.push(format!(
            "wg set {wg_dev} peer {wg_pk_b64} allowed-ips {}",
            allowed.join(",")
        ));
        for cidr in &allowed {
            cmds.push(format!(
                "ip route replace {cidr} dev {wg_dev} table {table}"
            ));
        }
    }

    let nft_script = render_pop_vlan_nftables(session, capabilities);
    if dry_run_only {
        return KernelDataplaneSyncReport {
            dry_run_only: true,
            commands_planned: cmds,
            nftables_script: nft_script,
            applied_to_kernel: false,
            status_message: "dry-run: planned Linux VRF, WireGuard peer & nftables scripts"
                .to_string(),
        };
    }

    let mut all_ok = true;
    let mut last_err = String::new();

    for line in &cmds {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match tokio::process::Command::new(parts[0])
            .args(&parts[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !stderr.contains("File exists") {
                    all_ok = false;
                    last_err = stderr.trim().to_string();
                }
            }
            Err(e) => {
                all_ok = false;
                last_err = e.to_string();
            }
        }
    }

    if let Ok(mut child) = tokio::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(nft_script.as_bytes()).await;
        }
        match child.wait_with_output().await {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                all_ok = false;
                last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            }
            Err(e) => {
                all_ok = false;
                last_err = e.to_string();
            }
        }
    } else {
        all_ok = false;
        if last_err.is_empty() {
            last_err = "nft binary unavailable".to_string();
        }
    }

    let status_message = if all_ok {
        format!("applied Linux VRF `{vrf}` (table {table}) and kernel nftables rules")
    } else {
        format!("kernel dataplane requires root/CAP_NET_ADMIN: {last_err}")
    };

    KernelDataplaneSyncReport {
        dry_run_only: false,
        commands_planned: cmds,
        nftables_script: nft_script,
        applied_to_kernel: all_ok,
        status_message,
    }
}

/// Render a Linux `nftables` table enforcing `CapabilityRule` ACLs inside a POP's Cloud VLAN VRF.
#[must_use]
pub fn render_pop_vlan_nftables(
    session: &PeerSessionConfig,
    capabilities: &[CapabilityRule],
) -> String {
    let vlan_short = &session.vlan_id.to_string()[..12];
    let table_name = format!("h2c_pop_vlan_{vlan_short}");
    let vrf = &session.vrf_interface;

    let mut rules = Vec::new();
    for cap in capabilities {
        match cap {
            CapabilityRule::AllowAll => {
                rules.push(format!("\t\tiifname \"{vrf}\" accept"));
            }
            CapabilityRule::AllowAllExceptDirectRdp => {
                rules.push(format!("\t\ttcp dport {RDP_DEFAULT_PORT} drop"));
                rules.push(format!("\t\tudp dport {RDP_DEFAULT_PORT} drop"));
                rules.push(format!("\t\tiifname \"{vrf}\" accept"));
            }
            CapabilityRule::DefaultDenyUnusedServices {
                enabled_service_ports,
            } => {
                for (proto, port) in enabled_service_ports {
                    if let Some(pname) = proto_nft_name(*proto) {
                        rules.push(format!("\t\t{pname} dport {port} accept"));
                    }
                }
            }
            CapabilityRule::AllowEndpoint {
                destination,
                protocol,
                port_range,
            } => {
                rules.push(render_endpoint_nft_rule(destination, *protocol, *port_range));
            }
        }
    }
    if rules.is_empty() {
        rules.push(format!("\t\tiifname \"{vrf}\" accept"));
    }

    format!(
        "table inet {table_name}\n\
         delete table inet {table_name}\n\
         table inet {table_name} {{\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority 0; policy drop;\n\
         \t\tct state established,related accept\n\
         {}\n\
         \t\tcounter drop\n\
         \t}}\n\
         }}\n",
        rules.join("\n")
    )
}

fn proto_nft_name(p: TransportProto) -> Option<&'static str> {
    match p {
        TransportProto::Tcp => Some("tcp"),
        TransportProto::Udp => Some("udp"),
        TransportProto::Icmp => Some("icmp"),
        TransportProto::Any => None,
    }
}

fn render_endpoint_nft_rule(
    destination: &IpCidr,
    proto: TransportProto,
    port_range: Option<(u16, u16)>,
) -> String {
    let dst = match destination {
        IpCidr::V4(_) => format!("ip daddr {destination}"),
        IpCidr::V6(_) => format!("ip6 daddr {destination}"),
    };
    let port_clause = match (proto_nft_name(proto), port_range) {
        (Some(p), Some((lo, hi))) if lo == hi => format!(" {p} dport {lo}"),
        (Some(p), Some((lo, hi))) => format!(" {p} dport {lo}-{hi}"),
        (Some(p), None) => format!(" meta l4proto {p}"),
        (None, _) => String::new(),
    };
    format!("\t\t{dst}{port_clause} accept")
}

/// Attach any framed L3 IPv4/IPv6 packet stream (e.g. a Linux persistent TUN pipe or virtual L3
/// socket using 2-byte big-endian packet length framing) directly to [`CloudVlanPopEngine`],
/// forwarding inbound packets into the Cloud VLAN switch/PQ trunk and writing outbound packets back.
pub async fn attach_framed_l3_tunnel_stream<S>(
    engine: Arc<CloudVlanPopEngine>,
    peer_id: VpnPeerIdentity,
    stream: S,
) -> Result<(PeerSessionConfig, tokio::task::JoinHandle<()>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (session, mut rx_from_vlan) = engine.on_peer_connect(peer_id.clone()).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    let eng_in = Arc::clone(&engine);
    let handle = tokio::spawn(async move {
        let reader_task = async {
            loop {
                let Ok(pkt_len) = reader.read_u16().await else {
                    break;
                };
                if pkt_len == 0 {
                    continue;
                }
                let mut pkt = vec![0u8; usize::from(pkt_len)];
                if reader.read_exact(&mut pkt).await.is_err() {
                    break;
                }
                let _ = eng_in.route_client_packet(&peer_id, &pkt).await;
            }
        };

        let writer_task = async {
            while let Some(egress_pkt) = rx_from_vlan.recv().await {
                let Ok(len_u16) = u16::try_from(egress_pkt.len()) else {
                    continue;
                };
                if writer.write_u16(len_u16).await.is_err() {
                    break;
                }
                if writer.write_all(&egress_pkt).await.is_err() {
                    break;
                }
            }
        };

        tokio::select! {
            _ = reader_task => {}
            _ = writer_task => {}
        }
    });

    Ok((session, handle))
}

/// Probe whether a Linux character TUN device path (e.g. `/dev/net/tun`) exists on this host.
pub async fn probe_linux_tun_node(path: &std::path::Path) -> Result<bool> {
    tokio::fs::try_exists(path)
        .await
        .map_err(|e| PluginError::Io(e.to_string()))
}
