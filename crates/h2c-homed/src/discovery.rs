//! Unicast Wide-Area DNS-SD (`RFC 6763`) + Split-Horizon LAN Hairpinning DNS Server (`home.arpa.`).
//!
//! - **Automatic LAN Hairpinning (`1–10 Gbps` at Home, Seamless Failover on 5G):**
//!   - Queries arriving from `#my-home`'s local LAN subnet (`192.168.1.0/24`, etc.) receive the
//!     **local LAN IP (`192.168.1.x`)** so phones and PCs on home Wi-Fi/Ethernet transfer directly
//!     at `1–10 Gbps` wire speed with `<1ms` latency and zero ISP bandwidth!
//!   - Queries arriving from the VPN Cloud VLAN (`10.x.y.0/24` or `fdxx::/48`) receive the
//!     **Cloud VLAN Gateway IP (`10.x.y.1` / `fdxx::1`)** — zero re-mounting or URL edits!
//! - **Firewall-Aware Unicast DNS-SD (`RFC 6763` + `SRV` `RFC 2782` + `SVCB` `RFC 9460`):**
//!   - **Only advertises features that are currently opted-in and open on [`HomeFeatureFirewall`]!**
//!   - Unused features remain completely silent and unadvertised in `_services._dns-sd._udp.home.arpa`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use h2c_advd::{
    DNS_QTYPE_ANY, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_SVCB, DNS_TYPE_TXT, DnsMessage, DnsRdata,
    DnsRecord,
    dns::{DNS_CLASS_IN, DNS_RCODE_FORMERR, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN},
};
use h2c_core::{HomeArpaEndpoints, HomeFeatureService, IpCidr, VlanId};
use tokio::net::UdpSocket;

use crate::{
    error::Result,
    firewall::{FeaturePortMap, HomeFeatureFirewall},
};

/// DNS `PTR` (`12`) and `SRV` (`33`) record type constants for RFC 6763 Unicast DNS-SD.
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_SRV: u16 = 33;

/// Split-horizon IP configuration for `h2c-homed`'s local LAN vs VPN Cloud VLAN interfaces.
#[derive(Clone, Debug)]
pub struct HairpinNetworkConfig {
    pub vlan_id: VlanId,
    /// Home LAN subnet CIDR(s) (e.g. `192.168.1.0/24`) that trigger local wire-speed LAN hairpinning.
    pub home_lan_cidrs: Vec<IpCidr>,
    /// Local LAN IPv4 address of the 24/7 home PC or H2C router (e.g. `192.168.1.10`).
    pub lan_ipv4: Ipv4Addr,
    /// Cloud VLAN IPv4 address of the home server/gateway (e.g. `10.200.42.1`).
    pub cloud_vlan_ipv4: Ipv4Addr,
    /// Cloud VLAN IPv6 ULA address of the home server/gateway (e.g. `fdxx:xxxx:xxxx::1`).
    pub cloud_vlan_ipv6: Ipv6Addr,
    pub ports: FeaturePortMap,
}

/// Answer a Unicast DNS-SD / `home.arpa.` DNS query applying split-horizon LAN hairpinning
/// and hiding any unused features disabled by [`HomeFeatureFirewall`].
pub async fn answer_home_arpa_dns_query(
    net_cfg: &HairpinNetworkConfig,
    firewall: &HomeFeatureFirewall,
    client_ip: IpAddr,
    raw_query: &[u8],
) -> DnsMessage {
    answer_home_arpa_dns_query_with_lan_devices(net_cfg, firewall, &[], client_ip, raw_query).await
}

/// Answer a Unicast DNS-SD / `home.arpa.` DNS query, also resolving discovered local LAN device
/// aliases (`<hostname>.home.arpa`) to their local IPv4 on home Wi-Fi or collision-free 1:1
/// `NETMAP` virtual IPv4 for remote Cloud VLAN clients.
pub async fn answer_home_arpa_dns_query_with_lan_devices(
    net_cfg: &HairpinNetworkConfig,
    firewall: &HomeFeatureFirewall,
    lan_devices: &[crate::lan_scan::DiscoveredLanDevice],
    client_ip: IpAddr,
    raw_query: &[u8],
) -> DnsMessage {
    let query = match DnsMessage::decode(raw_query) {
        Ok(q) => q,
        Err(_) => {
            let id = if raw_query.len() >= 2 {
                u16::from_be_bytes([raw_query[0], raw_query[1]])
            } else {
                0
            };
            return DnsMessage {
                id,
                flags: 0x8000 | DNS_RCODE_FORMERR,
                questions: Vec::new(),
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
        }
    };

    let rd_bit = query.flags & 0x0100;
    let Some(q) = query.questions.first() else {
        return empty_dns(&query, rd_bit, DNS_RCODE_FORMERR);
    };

    let qname = q.name.trim_end_matches('.').to_ascii_lowercase();
    let endpoints = HomeArpaEndpoints::for_vlan_id(&net_cfg.vlan_id);

    // Split-Horizon LAN Hairpinning decision:
    let is_on_home_lan = net_cfg.home_lan_cidrs.iter().any(|cidr| cidr.contains(client_ip));
    let target_v4 = if is_on_home_lan {
        net_cfg.lan_ipv4
    } else {
        net_cfg.cloud_vlan_ipv4
    };

    // 1. Check RFC 6763 Unicast DNS-SD service enumeration (`_services._dns-sd._udp.home.arpa`)
    if qname == "_services._dns-sd._udp.home.arpa"
        && (q.qtype == DNS_TYPE_PTR || q.qtype == DNS_QTYPE_ANY)
    {
        let mut answers = Vec::new();
        for (svc_type, _, _, _) in active_dns_sd_services(firewall, &net_cfg.ports).await {
            answers.push(DnsRecord {
                name: q.name.clone(),
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: encode_ptr_rdata(&svc_type),
            });
        }
        return DnsMessage {
            id: query.id,
            flags: 0x8400 | rd_bit | DNS_RCODE_NOERROR,
            questions: query.questions,
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
    }

    // 2. Check specific DNS-SD service types (`_s3._tcp.home.arpa`, `_nfs._tcp.home.arpa`, `_rdp._tcp.home.arpa`, etc.)
    for (svc_type, instance_name, target_host, port) in
        active_dns_sd_services(firewall, &net_cfg.ports).await
    {
        if qname == svc_type || qname == instance_name {
            let mut answers = Vec::new();
            let mut additionals = Vec::new();

            if q.qtype == DNS_TYPE_PTR || q.qtype == DNS_QTYPE_ANY {
                answers.push(DnsRecord {
                    name: svc_type.clone(),
                    class: DNS_CLASS_IN,
                    ttl: 30,
                    rdata: encode_ptr_rdata(&instance_name),
                });
            }
            let srv_rec = DnsRecord {
                name: instance_name.clone(),
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: encode_srv_rdata(0, 0, port, &target_host),
            };
            if q.qtype == DNS_TYPE_SRV || q.qtype == DNS_QTYPE_ANY {
                answers.push(srv_rec);
            } else {
                additionals.push(srv_rec);
            }

            additionals.push(DnsRecord {
                name: target_host.clone(),
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::A(target_v4),
            });
            additionals.push(DnsRecord {
                name: target_host,
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::Aaaa(net_cfg.cloud_vlan_ipv6),
            });

            return DnsMessage {
                id: query.id,
                flags: 0x8400 | rd_bit | DNS_RCODE_NOERROR,
                questions: query.questions,
                answers,
                authorities: Vec::new(),
                additionals,
            };
        }
    }

    // 3. Check `*.home.arpa` and `*.<vlan_prefix>.home.arpa` service hostnames — ONLY resolve if
    //    that feature is currently OPEN on `HomeFeatureFirewall`!
    let matched_feature_and_port: Option<(HomeFeatureService, u16, &str)> = if qname == endpoints.s3_local
        || qname == endpoints.s3_global_ca
        || qname == endpoints.files_local
        || qname == endpoints.files_global_ca
        || qname == endpoints.photos_local
        || qname == endpoints.photos_global_ca
    {
        Some((
            HomeFeatureService::ObjectStorage,
            net_cfg.ports.object_storage_tls_port,
            "h2",
        ))
    } else if qname == endpoints.nfs_local {
        Some((
            HomeFeatureService::NfsFileMount,
            net_cfg.ports.nfs_tcp_port,
            "nfs",
        ))
    } else if qname == endpoints.db_local || qname == endpoints.db_global_ca {
        Some((
            HomeFeatureService::RelationalDatabase,
            net_cfg.ports.database_port,
            "h2",
        ))
    } else if qname == endpoints.rdp_local || qname == endpoints.rdp_global_ca {
        Some((
            HomeFeatureService::RdpRemoteControl,
            net_cfg.ports.rdp_port,
            "rdp",
        ))
    } else if qname == endpoints.mail_local || qname == endpoints.mail_global_ca {
        Some((
            HomeFeatureService::MailVault,
            net_cfg.ports.mail_imap_port,
            "imap",
        ))
    } else if qname == endpoints.buddy_local || qname == endpoints.buddy_global_ca {
        Some((
            HomeFeatureService::BuddyBackup,
            net_cfg.ports.buddy_backup_port,
            "h2",
        ))
    } else {
        None
    };

    if let Some((feature, port, alpn)) = matched_feature_and_port {
        if !firewall.is_feature_open(feature).await {
            // Unused feature -> return NXDOMAIN so clients don't even attempt connection!
            return empty_dns(&query, rd_bit, DNS_RCODE_NXDOMAIN);
        }

        let mut answers = Vec::new();
        if q.qtype == DNS_TYPE_A || q.qtype == DNS_QTYPE_ANY {
            answers.push(DnsRecord {
                name: qname.clone(),
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::A(target_v4),
            });
        }
        if q.qtype == DNS_TYPE_AAAA || q.qtype == DNS_QTYPE_ANY {
            answers.push(DnsRecord {
                name: qname.clone(),
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::Aaaa(net_cfg.cloud_vlan_ipv6),
            });
        }
        if q.qtype == DNS_TYPE_SVCB || q.qtype == DNS_QTYPE_ANY {
            answers.push(DnsRecord {
                name: qname.clone(),
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::Svcb {
                    priority: 1,
                    target: ".".to_string(),
                    alpn: Some(alpn.to_string()),
                    port: Some(port),
                    ipv4_hint: Some(target_v4),
                    ipv6_hint: Some(net_cfg.cloud_vlan_ipv6),
                },
            });
        }
        if q.qtype == DNS_TYPE_TXT || q.qtype == DNS_QTYPE_ANY {
            let mode = if is_on_home_lan { "lan-hairpin" } else { "cloud-vlan" };
            answers.push(DnsRecord {
                name: qname,
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::Txt(format!("v=h2chome1; route={mode}; port={port}")),
            });
        }

        return DnsMessage {
            id: query.id,
            flags: 0x8400 | rd_bit | DNS_RCODE_NOERROR,
            questions: query.questions,
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
    }

    // Check discovered local LAN device aliases (`<hostname>.home.arpa`)!
    if (q.qtype == DNS_TYPE_A || q.qtype == DNS_QTYPE_ANY)
        && let Some(dev) = lan_devices
            .iter()
            .find(|d| d.dns_name.as_deref() == Some(qname.as_str()))
    {
        let resolved_ip = if is_on_home_lan {
            dev.ip_address
        } else {
            dev.netmap_ipv4.unwrap_or(dev.ip_address)
        };
        return DnsMessage {
            id: query.id,
            flags: 0x8400 | rd_bit | DNS_RCODE_NOERROR,
            questions: query.questions,
            answers: vec![DnsRecord {
                name: qname,
                class: DNS_CLASS_IN,
                ttl: 30,
                rdata: DnsRdata::A(resolved_ip),
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
    }

    empty_dns(&query, rd_bit, DNS_RCODE_NXDOMAIN)
}

/// Bind a UDP Unicast DNS-SD & Split-Horizon `home.arpa.` DNS server.
pub async fn spawn_home_dns_sd_server(
    bind_addr: SocketAddr,
    net_cfg: HairpinNetworkConfig,
    firewall: Arc<HomeFeatureFirewall>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let udp = Arc::new(UdpSocket::bind(bind_addr).await?);
    let local_addr = udp.local_addr()?;
    let sock = Arc::clone(&udp);

    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let pkt = buf[..n].to_vec();
            let resp = answer_home_arpa_dns_query(&net_cfg, &firewall, peer.ip(), &pkt).await;
            if let Ok(wire) = resp.encode() {
                let _ = sock.send_to(&wire, peer).await;
            }
        }
    });
    Ok((local_addr, handle))
}

async fn active_dns_sd_services(
    firewall: &HomeFeatureFirewall,
    ports: &FeaturePortMap,
) -> Vec<(String, String, String, u16)> {
    let mut out = Vec::new();
    if firewall
        .is_feature_open(HomeFeatureService::ObjectStorage)
        .await
    {
        out.push((
            "_s3._tcp.home.arpa".to_string(),
            "home-s3._s3._tcp.home.arpa".to_string(),
            "s3.home.arpa".to_string(),
            ports.object_storage_tls_port,
        ));
        out.push((
            "_webdavs._tcp.home.arpa".to_string(),
            "home-files._webdavs._tcp.home.arpa".to_string(),
            "files.home.arpa".to_string(),
            ports.object_storage_tls_port,
        ));
    }
    if firewall
        .is_feature_open(HomeFeatureService::NfsFileMount)
        .await
    {
        out.push((
            "_nfs._tcp.home.arpa".to_string(),
            "home-nfs._nfs._tcp.home.arpa".to_string(),
            "nfs.home.arpa".to_string(),
            ports.nfs_tcp_port,
        ));
    }
    if firewall
        .is_feature_open(HomeFeatureService::RelationalDatabase)
        .await
    {
        out.push((
            "_h2c-db._tcp.home.arpa".to_string(),
            "home-db._h2c-db._tcp.home.arpa".to_string(),
            "db.home.arpa".to_string(),
            ports.database_port,
        ));
    }
    if firewall
        .is_feature_open(HomeFeatureService::MailVault)
        .await
    {
        out.push((
            "_imap._tcp.home.arpa".to_string(),
            "home-mail._imap._tcp.home.arpa".to_string(),
            "mail.home.arpa".to_string(),
            ports.mail_imap_port,
        ));
    }
    if firewall
        .is_feature_open(HomeFeatureService::RdpRemoteControl)
        .await
    {
        out.push((
            "_rdp._tcp.home.arpa".to_string(),
            "home-rdp._rdp._tcp.home.arpa".to_string(),
            "rdp.home.arpa".to_string(),
            ports.rdp_port,
        ));
    }
    out
}

fn encode_ptr_rdata(target_fqdn: &str) -> DnsRdata {
    DnsRdata::Unknown {
        rr_type: DNS_TYPE_PTR,
        bytes: encode_uncompressed_dns_name(target_fqdn),
    }
}

fn encode_srv_rdata(priority: u16, weight: u16, port: u16, target_fqdn: &str) -> DnsRdata {
    let mut bytes = Vec::with_capacity(6 + target_fqdn.len() + 2);
    bytes.extend_from_slice(&priority.to_be_bytes());
    bytes.extend_from_slice(&weight.to_be_bytes());
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&encode_uncompressed_dns_name(target_fqdn));
    DnsRdata::Unknown {
        rr_type: DNS_TYPE_SRV,
        bytes,
    }
}

fn encode_uncompressed_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn empty_dns(query: &DnsMessage, rd_bit: u16, rcode: u16) -> DnsMessage {
    DnsMessage {
        id: query.id,
        flags: 0x8000 | rd_bit | rcode,
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}
