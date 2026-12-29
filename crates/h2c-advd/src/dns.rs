//! Native RFC 1035 / RFC 2181 §11 / RFC 9460 (`SVCB`) DNS Wire Server & Iterative Resolver
//! for extensionless `#domain` names (e.g. `#my-home`).
//!
//! Under RFC 2181 §11, DNS wire labels allow arbitrary 8-bit ASCII bytes, so `#my-home.` is
//! carried natively on `UDP/53` and `TCP/53` as a single top-level label (`\x08#my-home\x00`)
//! completely disjoint from ICANN's `[a-z0-9-]` TLDs:
//! - **H2C Root DNS Role:** Serves `#my-home. IN TXT "v=h2c1; pk=<121B-Ed448+SLH-DSA>..."`,
//!   `#my-home. IN NS <provider-ns>.`, and Additional glue `A` / `AAAA` / `SVCB` records.
//! - **VPN Provider Authoritative DNS Role:** Serves `#my-home. IN A`, `AAAA`, `TXT`, and
//!   RFC 9460 `SVCB` records advertising the provider's BGP-routed Cloud VLAN Server / Proxy IPs.
//! - **[`H2cDnsResolver`]:** Pure-DNS iterative resolver taking just `#my-home`, querying an H2C
//!   Root DNS server, verifying the 121-byte post-quantum root key, following `NS` delegations
//!   across multiple VPN providers, and returning all verified Cloud VLAN Server / Proxy IPs.

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use h2c_core::{
    AdvertisedVpnServer, DelegatedProviderNs, H2cDomain, HybridRootPublicKey, RootZoneClaim,
    RootZoneLog, VlanId, VpnTransport, format_h2c_dns_txt, parse_h2c_dns_txt,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use tracing::warn;

use crate::{
    error::{AdvdError, Result},
    server::AdvdNode,
    store::{RouteStore, unix_now},
};

/// Standard DNS `IN` class (`1`).
pub const DNS_CLASS_IN: u16 = 1;

/// DNS Resource Record types supported by H2C DNS.
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_NS: u16 = 2;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_OPT: u16 = 41; // EDNS(0) pseudo-record
pub const DNS_TYPE_SVCB: u16 = 64; // RFC 9460 Service Binding
pub const DNS_QTYPE_ANY: u16 = 255;

/// DNS Header RCODE values.
pub const DNS_RCODE_NOERROR: u16 = 0;
pub const DNS_RCODE_FORMERR: u16 = 1;
pub const DNS_RCODE_NXDOMAIN: u16 = 3;
pub const DNS_RCODE_REFUSED: u16 = 5;

// RFC 9460 SvcParamKeys (must be serialized in strictly ascending key order)
const SVCB_KEY_ALPN: u16 = 1;
const SVCB_KEY_PORT: u16 = 3;
const SVCB_KEY_IPV4HINT: u16 = 4;
const SVCB_KEY_IPV6HINT: u16 = 6;

const DEFAULT_DNS_TTL: u32 = 60;

/// Question entry inside a DNS packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Typed RDATA payloads encoded and decoded by the H2C DNS wire engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsRdata {
    A(Ipv4Addr),
    Ns(String),
    Txt(String),
    Aaaa(Ipv6Addr),
    Svcb {
        priority: u16,
        target: String,
        alpn: Option<String>,
        port: Option<u16>,
        ipv4_hint: Option<Ipv4Addr>,
        ipv6_hint: Option<Ipv6Addr>,
    },
    Unknown {
        rr_type: u16,
        bytes: Vec<u8>,
    },
}

impl DnsRdata {
    /// Return the numeric DNS `TYPE` code for this RDATA variant.
    #[must_use]
    pub fn rr_type(&self) -> u16 {
        match self {
            Self::A(_) => DNS_TYPE_A,
            Self::Ns(_) => DNS_TYPE_NS,
            Self::Txt(_) => DNS_TYPE_TXT,
            Self::Aaaa(_) => DNS_TYPE_AAAA,
            Self::Svcb { .. } => DNS_TYPE_SVCB,
            Self::Unknown { rr_type, .. } => *rr_type,
        }
    }
}

/// Resource Record inside a DNS Answer, Authority, or Additional section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub class: u16,
    pub ttl: u32,
    pub rdata: DnsRdata,
}

/// Complete RFC 1035 DNS Wire Message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    /// Build a standard recursive/iterative DNS query packet for `name` and `qtype`.
    #[must_use]
    pub fn new_query(id: u16, name: impl Into<String>, qtype: u16) -> Self {
        Self {
            id,
            flags: 0x0100, // RD = 1
            questions: vec![DnsQuestion {
                name: name.into(),
                qtype,
                qclass: DNS_CLASS_IN,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// Extract the 4-bit `RCODE` from `flags`.
    #[must_use]
    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }

    /// Return `true` if the `TC` (Truncated) header bit is set.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        (self.flags & 0x0200) != 0
    }

    /// Serialize this [`DnsMessage`] into RFC 1035 wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&self.id.to_be_bytes());
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        buf.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        buf.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        buf.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());

        for q in &self.questions {
            encode_dns_name(&q.name, &mut buf)?;
            buf.extend_from_slice(&q.qtype.to_be_bytes());
            buf.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rec in &self.answers {
            encode_dns_record(rec, &mut buf)?;
        }
        for rec in &self.authorities {
            encode_dns_record(rec, &mut buf)?;
        }
        for rec in &self.additionals {
            encode_dns_record(rec, &mut buf)?;
        }
        Ok(buf)
    }

    /// Decode an RFC 1035 DNS wire packet (supporting RFC 1035 §4.1.4 name compression and EDNS(0) `OPT`).
    pub fn decode(pkt: &[u8]) -> Result<Self> {
        if pkt.len() < 12 {
            return Err(AdvdError::BadRequest(
                "DNS packet shorter than 12-byte header".to_string(),
            ));
        }
        let id = u16::from_be_bytes([pkt[0], pkt[1]]);
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        let qd = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let an = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
        let ns = usize::from(u16::from_be_bytes([pkt[8], pkt[9]]));
        let ar = usize::from(u16::from_be_bytes([pkt[10], pkt[11]]));

        let mut pos = 12usize;
        let mut questions = Vec::with_capacity(qd.min(16));
        for _ in 0..qd {
            let name = decode_dns_name(pkt, &mut pos)?;
            let qtype = read_u16(pkt, &mut pos)?;
            let qclass = read_u16(pkt, &mut pos)?;
            questions.push(DnsQuestion {
                name,
                qtype,
                qclass,
            });
        }

        let mut answers = Vec::with_capacity(an.min(64));
        for _ in 0..an {
            if let Some(r) = decode_dns_record(pkt, &mut pos)? {
                answers.push(r);
            }
        }
        let mut authorities = Vec::with_capacity(ns.min(64));
        for _ in 0..ns {
            if let Some(r) = decode_dns_record(pkt, &mut pos)? {
                authorities.push(r);
            }
        }
        let mut additionals = Vec::with_capacity(ar.min(64));
        for _ in 0..ar {
            if let Some(r) = decode_dns_record(pkt, &mut pos)? {
                additionals.push(r);
            }
        }

        Ok(Self {
            id,
            flags,
            questions,
            answers,
            authorities,
            additionals,
        })
    }
}

/// Bind both `UDP` and `TCP` DNS sockets on `bind_addr` serving H2C Root Zone delegations and
/// Authoritative VPN Provider Cloud VLAN Server / Proxy records for `#*` queries.
pub async fn spawn_dns_server(
    node: Arc<AdvdNode>,
    bind_addr: SocketAddr,
) -> Result<(
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
)> {
    let udp = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| AdvdError::Transport(format!("bind DNS UDP {bind_addr}: {e}")))?;
    let actual_addr = udp
        .local_addr()
        .map_err(|e| AdvdError::Transport(format!("DNS UDP local_addr: {e}")))?;

    // Bind TCP on the exact same IP and port (RFC 1035 §4.2.2)
    let tcp = TcpListener::bind(actual_addr)
        .await
        .map_err(|e| AdvdError::Transport(format!("bind DNS TCP {actual_addr}: {e}")))?;

    let udp_node = Arc::clone(&node);
    let udp_sock = Arc::new(udp);
    let udp_handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await else {
                break;
            };
            let pkt = buf[..n].to_vec();
            let nd = Arc::clone(&udp_node);
            let sock = Arc::clone(&udp_sock);
            tokio::spawn(async move {
                let resp = handle_dns_wire_query(&nd.store, &pkt).await;
                if let Ok(mut encoded) = resp.encode() {
                    if encoded.len() > 1232 {
                        let mut tc_hdr = DnsMessage {
                            id: resp.id,
                            flags: resp.flags | 0x0200,
                            questions: resp.questions,
                            answers: Vec::new(),
                            authorities: Vec::new(),
                            additionals: Vec::new(),
                        };
                        tc_hdr.flags |= 0x0200;
                        if let Ok(short) = tc_hdr.encode() {
                            encoded = short;
                        }
                    }
                    let _ = sock.send_to(&encoded, peer).await;
                }
            });
        }
    });

    let tcp_node = Arc::clone(&node);
    let tcp_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp.accept().await else {
                break;
            };
            let nd = Arc::clone(&tcp_node);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    let mut qbuf = vec![0u8; qlen];
                    if stream.read_exact(&mut qbuf).await.is_err() {
                        break;
                    }
                    let resp = handle_dns_wire_query(&nd.store, &qbuf).await;
                    let Ok(encoded) = resp.encode() else {
                        break;
                    };
                    let Ok(rlen) = u16::try_from(encoded.len()) else {
                        warn!("DNS TCP response exceeded 65535 bytes");
                        break;
                    };
                    if stream.write_all(&rlen.to_be_bytes()).await.is_err()
                        || stream.write_all(&encoded).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    Ok((actual_addr, udp_handle, tcp_handle))
}

async fn handle_dns_wire_query(store: &RouteStore, raw_query: &[u8]) -> DnsMessage {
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
        return empty_response(&query, rd_bit, DNS_RCODE_FORMERR);
    };

    // H2C DNS strictly answers extensionless `#<label>` queries (e.g. `#my-home`); non-`#` names
    // receive `REFUSED` so split-horizon resolvers never accidentally shadow ICANN zones.
    let trimmed_qname = q.name.trim_end_matches('.');
    if !trimmed_qname.starts_with('#') || trimmed_qname.contains('.') {
        return empty_response(&query, rd_bit, DNS_RCODE_REFUSED);
    }
    let Ok(domain) = H2cDomain::parse_normalized(trimmed_qname) else {
        return empty_response(&query, rd_bit, DNS_RCODE_NXDOMAIN);
    };

    let now = unix_now();
    let owner_name = domain.as_str().to_string();

    // 1. Check if this `h2c-advd` is an Authoritative VPN Provider hosting `#domain` (when QTYPE != NS)
    if q.qtype != DNS_TYPE_NS
        && let Some(bundle) = store.search_domain_advertisements(&domain, now).await
    {
        let mut answers = Vec::new();

        // Emit `TXT` with the 121-byte Ed448 + SLH-DSA-SHAKE-256f root public key
        let maybe_root_pk = bundle
            .descriptor
            .as_ref()
            .map(|d| &d.payload.root_public_key)
            .or_else(|| {
                bundle
                    .pop_routes
                    .first()
                    .map(|r| &r.sra.payload.delegation.payload.root_public_key)
            });

        if (q.qtype == DNS_TYPE_TXT || q.qtype == DNS_QTYPE_ANY)
            && let Some(root_pk) = maybe_root_pk
            && let Ok(txt) = format_h2c_dns_txt(root_pk)
        {
            answers.push(DnsRecord {
                name: owner_name.clone(),
                class: DNS_CLASS_IN,
                ttl: DEFAULT_DNS_TTL,
                rdata: DnsRdata::Txt(txt),
            });
        }

        // Collect all BGP-routed Cloud VLAN Server / Proxy endpoints for `#domain`
        let mut endpoints: BTreeSet<AdvertisedVpnServer> = BTreeSet::new();
        for srv in &bundle.provider_servers {
            endpoints.insert(srv.clone());
        }
        for route in &bundle.pop_routes {
            for srv in &route.sra.payload.vpn_servers {
                endpoints.insert(srv.clone());
            }
        }

        let mut v4_set = BTreeSet::new();
        let mut v6_set = BTreeSet::new();
        for ep in &endpoints {
            match ep.server_ip {
                IpAddr::V4(v4) => {
                    v4_set.insert(v4);
                }
                IpAddr::V6(v6) => {
                    v6_set.insert(v6);
                }
            }
        }

        if q.qtype == DNS_TYPE_A || q.qtype == DNS_QTYPE_ANY {
            for v4 in v4_set {
                answers.push(DnsRecord {
                    name: owner_name.clone(),
                    class: DNS_CLASS_IN,
                    ttl: DEFAULT_DNS_TTL,
                    rdata: DnsRdata::A(v4),
                });
            }
        }
        if q.qtype == DNS_TYPE_AAAA || q.qtype == DNS_QTYPE_ANY {
            for v6 in v6_set {
                answers.push(DnsRecord {
                    name: owner_name.clone(),
                    class: DNS_CLASS_IN,
                    ttl: DEFAULT_DNS_TTL,
                    rdata: DnsRdata::Aaaa(v6),
                });
            }
        }
        if q.qtype == DNS_TYPE_SVCB || q.qtype == DNS_QTYPE_ANY {
            for (idx, ep) in endpoints.iter().enumerate() {
                let (v4_hint, v6_hint) = match ep.server_ip {
                    IpAddr::V4(v4) => (Some(v4), None),
                    IpAddr::V6(v6) => (None, Some(v6)),
                };
                answers.push(DnsRecord {
                    name: owner_name.clone(),
                    class: DNS_CLASS_IN,
                    ttl: DEFAULT_DNS_TTL,
                    rdata: DnsRdata::Svcb {
                        priority: (idx as u16).saturating_add(1),
                        target: ".".to_string(),
                        alpn: Some(transport_to_alpn(ep.transport).to_string()),
                        port: Some(ep.port),
                        ipv4_hint: v4_hint,
                        ipv6_hint: v6_hint,
                    },
                });
            }
        }

        return DnsMessage {
            id: query.id,
            flags: 0x8400 | rd_bit | DNS_RCODE_NOERROR, // QR=1, AA=1
            questions: query.questions,
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
    }

    // 2. Otherwise check the Zero-Knowledge H2C Global Root Zone (`RootZoneLog`) for `#domain`
    //    by computing its blinded commitment and decrypting `delegated_ns` in volatile memory!
    if let Some((claim, delegated_ns)) = store.lookup_root_zone_claim(&domain, now).await {
        return build_root_referral_response(&query, rd_bit, &owner_name, &claim, &delegated_ns);
    }

    empty_response(&query, rd_bit, DNS_RCODE_NXDOMAIN)
}

/// Answer an RFC 1035 DNS wire query directly against a [`RootZoneLog`] (`root-dns.openh2c.org`),
/// computing `#domain`'s blinded [`h2c_core::DomainCommitment`] and decrypting `delegated_ns`
/// strictly in volatile memory without storing or logging the queried `#domain`.
#[must_use]
pub fn answer_root_zone_dns_query(
    log: &RootZoneLog,
    raw_query: &[u8],
    now_unix: u64,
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
        return empty_response(&query, rd_bit, DNS_RCODE_FORMERR);
    };
    let trimmed_qname = q.name.trim_end_matches('.');
    if !trimmed_qname.starts_with('#') || trimmed_qname.contains('.') {
        return empty_response(&query, rd_bit, DNS_RCODE_REFUSED);
    }
    let Ok(domain) = H2cDomain::parse_normalized(trimmed_qname) else {
        return empty_response(&query, rd_bit, DNS_RCODE_NXDOMAIN);
    };

    if let Some(claim) = log.lookup(&domain)
        && now_unix < claim.payload.expires_at_unix
        && let Ok(delegated_ns) = claim.decrypt_delegated_ns(&domain)
    {
        return build_root_referral_response(
            &query,
            rd_bit,
            domain.as_str(),
            claim,
            &delegated_ns,
        );
    }

    empty_response(&query, rd_bit, DNS_RCODE_NXDOMAIN)
}

fn build_root_referral_response(
    query: &DnsMessage,
    rd_bit: u16,
    owner_name: &str,
    claim: &RootZoneClaim,
    delegated_ns: &[DelegatedProviderNs],
) -> DnsMessage {
    let qtype = query.questions.first().map_or(DNS_QTYPE_ANY, |q| q.qtype);
    let mut answers = Vec::new();
    let mut authorities = Vec::new();
    let mut additionals = Vec::new();

    if let Ok(txt) = format_h2c_dns_txt(&claim.payload.root_public_key) {
        let txt_rec = DnsRecord {
            name: owner_name.to_string(),
            class: DNS_CLASS_IN,
            ttl: 300,
            rdata: DnsRdata::Txt(txt),
        };
        if qtype == DNS_TYPE_TXT || qtype == DNS_QTYPE_ANY {
            answers.push(txt_rec);
        } else {
            additionals.push(txt_rec);
        }
    }

    for ns in delegated_ns {
        let ns_host = ns.ns_hostname.trim_end_matches('.').to_string();
        let ns_rec = DnsRecord {
            name: owner_name.to_string(),
            class: DNS_CLASS_IN,
            ttl: 300,
            rdata: DnsRdata::Ns(ns_host.clone()),
        };
        if qtype == DNS_TYPE_NS || qtype == DNS_QTYPE_ANY {
            answers.push(ns_rec);
        } else {
            authorities.push(ns_rec);
        }

        for glue in &ns.glue_endpoints {
            match glue.ip() {
                IpAddr::V4(v4) => {
                    additionals.push(DnsRecord {
                        name: ns_host.clone(),
                        class: DNS_CLASS_IN,
                        ttl: 300,
                        rdata: DnsRdata::A(v4),
                    });
                    additionals.push(DnsRecord {
                        name: ns_host.clone(),
                        class: DNS_CLASS_IN,
                        ttl: 300,
                        rdata: DnsRdata::Svcb {
                            priority: 1,
                            target: ".".to_string(),
                            alpn: Some("dns".to_string()),
                            port: Some(glue.port()),
                            ipv4_hint: Some(v4),
                            ipv6_hint: None,
                        },
                    });
                }
                IpAddr::V6(v6) => {
                    additionals.push(DnsRecord {
                        name: ns_host.clone(),
                        class: DNS_CLASS_IN,
                        ttl: 300,
                        rdata: DnsRdata::Aaaa(v6),
                    });
                    additionals.push(DnsRecord {
                        name: ns_host.clone(),
                        class: DNS_CLASS_IN,
                        ttl: 300,
                        rdata: DnsRdata::Svcb {
                            priority: 1,
                            target: ".".to_string(),
                            alpn: Some("dns".to_string()),
                            port: Some(glue.port()),
                            ipv4_hint: None,
                            ipv6_hint: Some(v6),
                        },
                    });
                }
            }
        }
    }

    let aa_flag = if qtype == DNS_TYPE_NS || qtype == DNS_TYPE_TXT {
        0x0400
    } else {
        0
    };
    DnsMessage {
        id: query.id,
        flags: 0x8000 | aa_flag | rd_bit | DNS_RCODE_NOERROR,
        questions: query.questions.clone(),
        answers,
        authorities,
        additionals,
    }
}

fn empty_response(query: &DnsMessage, rd_bit: u16, rcode: u16) -> DnsMessage {
    DnsMessage {
        id: query.id,
        flags: 0x8000 | rd_bit | rcode,
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

/// Verified output of resolving an extensionless `#domain` (e.g. `#my-home`) over standard DNS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResolvedDomain {
    pub domain: H2cDomain,
    pub vlan_id: VlanId,
    pub root_public_key: HybridRootPublicKey,
    pub delegated_nameservers: Vec<String>,
    pub ipv4_servers: Vec<Ipv4Addr>,
    pub ipv6_servers: Vec<Ipv6Addr>,
    pub service_endpoints: Vec<AdvertisedVpnServer>,
}

/// Iterative DNS resolver for extensionless `#domain` names (`#my-home`) speaking RFC 1035 UDP/TCP DNS.
#[derive(Clone, Debug)]
pub struct H2cDnsResolver {
    root_dns_servers: Vec<SocketAddr>,
    timeout: Duration,
}

impl H2cDnsResolver {
    /// Configure an H2C DNS resolver pointed at one or more opt-in **H2C Root DNS Server** addresses.
    pub fn new(root_dns_servers: Vec<SocketAddr>) -> Result<Self> {
        if root_dns_servers.is_empty() {
            return Err(AdvdError::BadRequest(
                "H2cDnsResolver requires at least one H2C Root DNS server address".to_string(),
            ));
        }
        Ok(Self {
            root_dns_servers,
            timeout: Duration::from_secs(4),
        })
    }

    /// Send a single RFC 1035 DNS query to `server` over UDP (automatically falling back to TCP if `TC=1`).
    pub async fn query_dns(
        &self,
        server: SocketAddr,
        qname: &str,
        qtype: u16,
    ) -> Result<DnsMessage> {
        let id = u16::from_be_bytes(
            h2c_core::crypto::hash::random_array::<2>().unwrap_or([0x42, 0x24]),
        );
        let msg = DnsMessage::new_query(id, qname, qtype);
        let wire = msg.encode()?;

        let bind_any: SocketAddr = if server.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid v4")
        } else {
            "[::]:0".parse().expect("valid v6")
        };
        let udp = UdpSocket::bind(bind_any)
            .await
            .map_err(|e| AdvdError::Transport(format!("DNS client UDP bind: {e}")))?;
        udp.send_to(&wire, server)
            .await
            .map_err(|e| AdvdError::Transport(format!("DNS UDP send to {server}: {e}")))?;

        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(self.timeout, udp.recv_from(&mut buf))
            .await
            .map_err(|_| AdvdError::Transport(format!("DNS UDP timeout querying {server}")))?
            .map_err(|e| AdvdError::Transport(format!("DNS UDP recv: {e}")))?;

        let decoded = DnsMessage::decode(&buf[..n])?;
        if !decoded.is_truncated() {
            return Ok(decoded);
        }

        // RFC 1035 §4.2.2 TCP fallback when Truncated bit is set
        let mut tcp = tokio::time::timeout(self.timeout, TcpStream::connect(server))
            .await
            .map_err(|_| AdvdError::Transport(format!("DNS TCP timeout connecting {server}")))?
            .map_err(|e| AdvdError::Transport(format!("DNS TCP connect {server}: {e}")))?;
        let qlen = (wire.len() as u16).to_be_bytes();
        tcp.write_all(&qlen)
            .await
            .map_err(|e| AdvdError::Transport(format!("DNS TCP write len: {e}")))?;
        tcp.write_all(&wire)
            .await
            .map_err(|e| AdvdError::Transport(format!("DNS TCP write body: {e}")))?;
        let mut rlen_buf = [0u8; 2];
        tcp.read_exact(&mut rlen_buf)
            .await
            .map_err(|e| AdvdError::Transport(format!("DNS TCP read len: {e}")))?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        let mut rbuf = vec![0u8; rlen];
        tcp.read_exact(&mut rbuf)
            .await
            .map_err(|e| AdvdError::Transport(format!("DNS TCP read body: {e}")))?;
        DnsMessage::decode(&rbuf)
    }

    /// Iteratively resolve an extensionless `#domain` (e.g. `#my-home`) over standard DNS:
    /// 1. Queries the H2C Root DNS Server for `#my-home.` (`ANY`), obtaining the 121-byte
    ///    `Ed448 + SLH-DSA-SHAKE-256f` root key (`TXT`) and delegated VPN Provider `NS` + glue records.
    /// 2. Queries every delegated VPN Provider's authoritative DNS server for `#my-home.` (`ANY`),
    ///    verifying key continuity against the Root Zone's `VlanId` and harvesting all BGP-routed
    ///    Cloud VLAN Server / Proxy `A`, `AAAA`, and RFC 9460 `SVCB` records.
    pub async fn resolve_domain(&self, domain: &H2cDomain) -> Result<DnsResolvedDomain> {
        let qname = domain.as_str();
        let mut root_resp: Option<DnsMessage> = None;
        for &root_srv in &self.root_dns_servers {
            if let Ok(resp) = self.query_dns(root_srv, qname, DNS_QTYPE_ANY).await
                && resp.rcode() == DNS_RCODE_NOERROR
            {
                root_resp = Some(resp);
                break;
            }
        }
        let root_msg = root_resp.ok_or_else(|| {
            AdvdError::NotFound(format!("DNS NXDOMAIN for {domain} at H2C Root DNS"))
        })?;

        // Extract the 121-byte HybridRootPublicKey & VlanId from Root Zone TXT
        let (root_pk, vlan_id) = extract_verified_txt_key(&root_msg).ok_or_else(|| {
            AdvdError::BadRequest(format!(
                "H2C Root DNS response for {domain} missing valid `v=h2c1; pk=...` TXT record"
            ))
        })?;

        // Collect NS names and glue SocketAddrs (or direct answers if root server is also authoritative!)
        let mut ns_names = Vec::new();
        let mut glue_by_ns: HashMap<String, Vec<SocketAddr>> = HashMap::new();
        for rec in root_msg.answers.iter().chain(root_msg.authorities.iter()) {
            if let DnsRdata::Ns(ns_host) = &rec.rdata {
                let norm = ns_host.trim_end_matches('.').to_ascii_lowercase();
                if !ns_names.contains(&norm) {
                    ns_names.push(norm);
                }
            }
        }
        for rec in &root_msg.additionals {
            let norm = rec.name.trim_end_matches('.').to_ascii_lowercase();
            match &rec.rdata {
                DnsRdata::Svcb {
                    port,
                    ipv4_hint,
                    ipv6_hint,
                    ..
                } => {
                    let p = port.unwrap_or(53);
                    if let Some(v4) = ipv4_hint {
                        glue_by_ns
                            .entry(norm.clone())
                            .or_default()
                            .push(SocketAddr::new(IpAddr::V4(*v4), p));
                    }
                    if let Some(v6) = ipv6_hint {
                        glue_by_ns
                            .entry(norm)
                            .or_default()
                            .push(SocketAddr::new(IpAddr::V6(*v6), p));
                    }
                }
                DnsRdata::A(v4) => {
                    let list = glue_by_ns.entry(norm).or_default();
                    if !list.iter().any(|s| s.ip() == IpAddr::V4(*v4)) {
                        list.push(SocketAddr::new(IpAddr::V4(*v4), 53));
                    }
                }
                DnsRdata::Aaaa(v6) => {
                    let list = glue_by_ns.entry(norm).or_default();
                    if !list.iter().any(|s| s.ip() == IpAddr::V6(*v6)) {
                        list.push(SocketAddr::new(IpAddr::V6(*v6), 53));
                    }
                }
                _ => {}
            }
        }

        let mut v4_servers = BTreeSet::new();
        let mut v6_servers = BTreeSet::new();
        let mut svc_endpoints = BTreeSet::new();

        // Harvest any direct answers if the queried server was already authoritative
        harvest_provider_answers(&root_msg, &mut v4_servers, &mut v6_servers, &mut svc_endpoints);

        // Follow every NS delegation across all VPN providers hosting `#domain`!
        for ns in &ns_names {
            let Some(addrs) = glue_by_ns.get(ns) else {
                continue;
            };
            for &ns_sock in addrs {
                let Ok(auth_msg) = self.query_dns(ns_sock, qname, DNS_QTYPE_ANY).await else {
                    continue;
                };
                if auth_msg.rcode() != DNS_RCODE_NOERROR {
                    continue;
                }
                // Verify provider's TXT root key matches the H2C Root Zone's `vlan_id`!
                if let Some((_, provider_vlan_id)) = extract_verified_txt_key(&auth_msg) {
                    if provider_vlan_id != vlan_id {
                        // Reject hijacked/misconfigured authoritative nameserver!
                        continue;
                    }
                } else {
                    continue;
                }
                harvest_provider_answers(
                    &auth_msg,
                    &mut v4_servers,
                    &mut v6_servers,
                    &mut svc_endpoints,
                );
                break;
            }
        }

        Ok(DnsResolvedDomain {
            domain: domain.clone(),
            vlan_id,
            root_public_key: root_pk,
            delegated_nameservers: ns_names,
            ipv4_servers: v4_servers.into_iter().collect(),
            ipv6_servers: v6_servers.into_iter().collect(),
            service_endpoints: svc_endpoints.into_iter().collect(),
        })
    }
}

fn extract_verified_txt_key(msg: &DnsMessage) -> Option<(HybridRootPublicKey, VlanId)> {
    for rec in msg.answers.iter().chain(msg.additionals.iter()) {
        if let DnsRdata::Txt(txt) = &rec.rdata
            && let Ok(pair) = parse_h2c_dns_txt(txt)
        {
            return Some(pair);
        }
    }
    None
}

fn harvest_provider_answers(
    msg: &DnsMessage,
    v4_out: &mut BTreeSet<Ipv4Addr>,
    v6_out: &mut BTreeSet<Ipv6Addr>,
    svc_out: &mut BTreeSet<AdvertisedVpnServer>,
) {
    for rec in &msg.answers {
        match &rec.rdata {
            DnsRdata::A(v4) => {
                v4_out.insert(*v4);
            }
            DnsRdata::Aaaa(v6) => {
                v6_out.insert(*v6);
            }
            DnsRdata::Svcb {
                alpn,
                port,
                ipv4_hint,
                ipv6_hint,
                ..
            } => {
                let Some(transport) = alpn.as_deref().and_then(alpn_to_transport) else {
                    continue;
                };
                let p = port.unwrap_or_else(|| default_port(transport));
                if let Some(v4) = ipv4_hint {
                    v4_out.insert(*v4);
                    svc_out.insert(AdvertisedVpnServer {
                        server_ip: IpAddr::V4(*v4),
                        port: p,
                        transport,
                        server_public_id: None,
                        region: None,
                    });
                }
                if let Some(v6) = ipv6_hint {
                    v6_out.insert(*v6);
                    svc_out.insert(AdvertisedVpnServer {
                        server_ip: IpAddr::V6(*v6),
                        port: p,
                        transport,
                        server_public_id: None,
                        region: None,
                    });
                }
            }
            _ => {}
        }
    }
}

fn transport_to_alpn(t: VpnTransport) -> &'static str {
    match t {
        VpnTransport::WireGuard => "wireguard",
        VpnTransport::IpsecIkev2 => "ikev2",
        VpnTransport::OpenVpn => "openvpn",
    }
}

fn alpn_to_transport(s: &str) -> Option<VpnTransport> {
    match s {
        "wireguard" | "wg" => Some(VpnTransport::WireGuard),
        "ikev2" | "ipsec" => Some(VpnTransport::IpsecIkev2),
        "openvpn" | "ovpn" => Some(VpnTransport::OpenVpn),
        _ => None,
    }
}

fn default_port(t: VpnTransport) -> u16 {
    match t {
        VpnTransport::WireGuard => 51820,
        VpnTransport::IpsecIkev2 => 4500,
        VpnTransport::OpenVpn => 1194,
    }
}

// ============================================================================
// RFC 1035 / RFC 9460 Low-Level Wire Helpers
// ============================================================================

fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(AdvdError::BadRequest(format!(
                "invalid DNS label length in `{name}`"
            )));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

fn decode_dns_name(pkt: &[u8], pos: &mut usize) -> Result<String> {
    let mut labels = Vec::new();
    let mut cur = *pos;
    let mut jumped = false;
    let mut jumps = 0usize;

    loop {
        if cur >= pkt.len() {
            return Err(AdvdError::BadRequest("truncated DNS name".to_string()));
        }
        let len_byte = pkt[cur];
        if len_byte == 0 {
            if !jumped {
                *pos = cur + 1;
            }
            break;
        }
        if (len_byte & 0xc0) == 0xc0 {
            if cur + 1 >= pkt.len() {
                return Err(AdvdError::BadRequest("truncated DNS compression pointer".to_string()));
            }
            if !jumped {
                *pos = cur + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 16 {
                return Err(AdvdError::BadRequest("DNS compression pointer loop".to_string()));
            }
            let offset =
                usize::from(u16::from_be_bytes([len_byte & 0x3f, pkt[cur + 1]]));
            if offset >= pkt.len() {
                return Err(AdvdError::BadRequest("DNS pointer out of bounds".to_string()));
            }
            cur = offset;
            continue;
        }
        if (len_byte & 0xc0) != 0 {
            return Err(AdvdError::BadRequest("invalid DNS label header bits".to_string()));
        }
        let l = usize::from(len_byte);
        cur += 1;
        if cur + l > pkt.len() {
            return Err(AdvdError::BadRequest("truncated DNS label bytes".to_string()));
        }
        let label_str = std::str::from_utf8(&pkt[cur..cur + l])
            .map_err(|_| AdvdError::BadRequest("non-UTF8 DNS label".to_string()))?;
        labels.push(label_str.to_string());
        cur += l;
    }

    if labels.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(labels.join("."))
    }
}

fn encode_dns_record(rec: &DnsRecord, out: &mut Vec<u8>) -> Result<()> {
    encode_dns_name(&rec.name, out)?;
    out.extend_from_slice(&rec.rdata.rr_type().to_be_bytes());
    out.extend_from_slice(&rec.class.to_be_bytes());
    out.extend_from_slice(&rec.ttl.to_be_bytes());

    let mut rdata_buf = Vec::new();
    match &rec.rdata {
        DnsRdata::A(v4) => rdata_buf.extend_from_slice(&v4.octets()),
        DnsRdata::Aaaa(v6) => rdata_buf.extend_from_slice(&v6.octets()),
        DnsRdata::Ns(host) => encode_dns_name(host, &mut rdata_buf)?,
        DnsRdata::Txt(text) => {
            let raw = text.as_bytes();
            if raw.is_empty() {
                rdata_buf.push(0);
            } else {
                for chunk in raw.chunks(255) {
                    rdata_buf.push(chunk.len() as u8);
                    rdata_buf.extend_from_slice(chunk);
                }
            }
        }
        DnsRdata::Svcb {
            priority,
            target,
            alpn,
            port,
            ipv4_hint,
            ipv6_hint,
        } => {
            rdata_buf.extend_from_slice(&priority.to_be_bytes());
            encode_dns_name(target, &mut rdata_buf)?;
            // SvcParams in strictly ascending SvcParamKey order (1, 3, 4, 6)
            if let Some(a) = alpn {
                let ab = a.as_bytes();
                let plen = u16::try_from(1 + ab.len()).map_err(|_| {
                    AdvdError::BadRequest("SVCB ALPN too long".to_string())
                })?;
                rdata_buf.extend_from_slice(&SVCB_KEY_ALPN.to_be_bytes());
                rdata_buf.extend_from_slice(&plen.to_be_bytes());
                rdata_buf.push(ab.len() as u8);
                rdata_buf.extend_from_slice(ab);
            }
            if let Some(p) = port {
                rdata_buf.extend_from_slice(&SVCB_KEY_PORT.to_be_bytes());
                rdata_buf.extend_from_slice(&2u16.to_be_bytes());
                rdata_buf.extend_from_slice(&p.to_be_bytes());
            }
            if let Some(v4) = ipv4_hint {
                rdata_buf.extend_from_slice(&SVCB_KEY_IPV4HINT.to_be_bytes());
                rdata_buf.extend_from_slice(&4u16.to_be_bytes());
                rdata_buf.extend_from_slice(&v4.octets());
            }
            if let Some(v6) = ipv6_hint {
                rdata_buf.extend_from_slice(&SVCB_KEY_IPV6HINT.to_be_bytes());
                rdata_buf.extend_from_slice(&16u16.to_be_bytes());
                rdata_buf.extend_from_slice(&v6.octets());
            }
        }
        DnsRdata::Unknown { bytes, .. } => rdata_buf.extend_from_slice(bytes),
    }

    let rdlen = u16::try_from(rdata_buf.len())
        .map_err(|_| AdvdError::BadRequest("DNS RDATA exceeds 65535 bytes".to_string()))?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rdata_buf);
    Ok(())
}

fn decode_dns_record(pkt: &[u8], pos: &mut usize) -> Result<Option<DnsRecord>> {
    let name = decode_dns_name(pkt, pos)?;
    let rr_type = read_u16(pkt, pos)?;
    let class = read_u16(pkt, pos)?;
    let ttl = read_u32(pkt, pos)?;
    let rdlen = usize::from(read_u16(pkt, pos)?);
    if *pos + rdlen > pkt.len() {
        return Err(AdvdError::BadRequest("truncated DNS RDATA".to_string()));
    }
    let rdata_start = *pos;
    let rdata_end = rdata_start + rdlen;
    *pos = rdata_end;

    // Ignore EDNS(0) OPT pseudo-records cleanly
    if rr_type == DNS_TYPE_OPT {
        return Ok(None);
    }

    let rdata = match rr_type {
        DNS_TYPE_A if rdlen == 4 => DnsRdata::A(Ipv4Addr::new(
            pkt[rdata_start],
            pkt[rdata_start + 1],
            pkt[rdata_start + 2],
            pkt[rdata_start + 3],
        )),
        DNS_TYPE_AAAA if rdlen == 16 => {
            let octets: [u8; 16] = pkt[rdata_start..rdata_end].try_into().expect("16 bytes");
            DnsRdata::Aaaa(Ipv6Addr::from(octets))
        }
        DNS_TYPE_NS => {
            let mut sub_pos = rdata_start;
            let ns_name = decode_dns_name(pkt, &mut sub_pos)?;
            DnsRdata::Ns(ns_name)
        }
        DNS_TYPE_TXT => {
            let mut cur = rdata_start;
            let mut text = String::new();
            while cur < rdata_end {
                let slen = usize::from(pkt[cur]);
                cur += 1;
                if cur + slen > rdata_end {
                    return Err(AdvdError::BadRequest("truncated DNS TXT chunk".to_string()));
                }
                let part = std::str::from_utf8(&pkt[cur..cur + slen])
                    .map_err(|_| AdvdError::BadRequest("non-UTF8 DNS TXT".to_string()))?;
                text.push_str(part);
                cur += slen;
            }
            DnsRdata::Txt(text)
        }
        DNS_TYPE_SVCB => {
            let mut sub_pos = rdata_start;
            let priority = read_u16(pkt, &mut sub_pos)?;
            let target = decode_dns_name(pkt, &mut sub_pos)?;
            let mut alpn = None;
            let mut port = None;
            let mut ipv4_hint = None;
            let mut ipv6_hint = None;
            while sub_pos < rdata_end {
                let pkey = read_u16(pkt, &mut sub_pos)?;
                let plen = usize::from(read_u16(pkt, &mut sub_pos)?);
                if sub_pos + plen > rdata_end {
                    return Err(AdvdError::BadRequest("truncated SVCB param".to_string()));
                }
                let pval = &pkt[sub_pos..sub_pos + plen];
                sub_pos += plen;
                match pkey {
                    SVCB_KEY_ALPN if !pval.is_empty() => {
                        let alen = usize::from(pval[0]);
                        if 1 + alen <= pval.len()
                            && let Ok(s) = std::str::from_utf8(&pval[1..1 + alen])
                        {
                            alpn = Some(s.to_string());
                        }
                    }
                    SVCB_KEY_PORT if plen == 2 => {
                        port = Some(u16::from_be_bytes([pval[0], pval[1]]));
                    }
                    SVCB_KEY_IPV4HINT if plen >= 4 => {
                        ipv4_hint = Some(Ipv4Addr::new(pval[0], pval[1], pval[2], pval[3]));
                    }
                    SVCB_KEY_IPV6HINT if plen >= 16 => {
                        let octets: [u8; 16] = pval[0..16].try_into().expect("16 bytes");
                        ipv6_hint = Some(Ipv6Addr::from(octets));
                    }
                    _ => {}
                }
            }
            DnsRdata::Svcb {
                priority,
                target,
                alpn,
                port,
                ipv4_hint,
                ipv6_hint,
            }
        }
        other => DnsRdata::Unknown {
            rr_type: other,
            bytes: pkt[rdata_start..rdata_end].to_vec(),
        },
    };

    Ok(Some(DnsRecord {
        name,
        class,
        ttl,
        rdata,
    }))
}

fn read_u16(pkt: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > pkt.len() {
        return Err(AdvdError::BadRequest("truncated u16 in DNS packet".to_string()));
    }
    let val = u16::from_be_bytes([pkt[*pos], pkt[*pos + 1]]);
    *pos += 2;
    Ok(val)
}

fn read_u32(pkt: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > pkt.len() {
        return Err(AdvdError::BadRequest("truncated u32 in DNS packet".to_string()));
    }
    let val = u32::from_be_bytes([pkt[*pos], pkt[*pos + 1], pkt[*pos + 2], pkt[*pos + 3]]);
    *pos += 4;
    Ok(val)
}
