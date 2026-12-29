//! Native RFC 4271 BGP-4 + RFC 4760 Multiprotocol (IPv4 & IPv6 Unicast) Cloud VLAN Server / Proxy
//! Route Speaker & FRRouting / BIRD Configuration Emitters.
//!
//! Lets standard Internet BGP work **as intended**:
//! - When a VPN POP hosts active `#domain` Cloud VLAN tunnels, `BgpProxySpeaker` peers directly
//!   over TCP (RFC 4271 / RFC 4760 / RFC 6793 4-byte ASN) with the POP's edge router (FRRouting,
//!   BIRD, GoBGP, Juniper, Arista, or upstream ISP) and emits `BGP UPDATE` messages advertising
//!   the provider's **Cloud VLAN Server / Proxy IPv4 and IPv6 prefixes**.
//! - When all Cloud VLAN tunnels drain or fail over off the POP, `BgpProxySpeaker` emits a
//!   `BGP UPDATE` withdrawing those proxy prefixes so global/anycast BGP steers traffic to
//!   healthy POPs automatically.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use h2c_core::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tracing::{debug, info, warn};

use crate::error::{PluginError, Result};

/// Standard 16-byte all-ones BGP-4 message marker (RFC 4271 §4.1).
pub const BGP_MARKER: [u8; 16] = [0xff; 16];
/// BGP-4 protocol version (`4`).
pub const BGP_VERSION_4: u8 = 4;
/// RFC 6793 2-byte transitional ASN (`23456`) used when `local_asn > 65535`.
pub const BGP_AS_TRANS: u16 = 23_456;

const BGP_MSG_OPEN: u8 = 1;
const BGP_MSG_UPDATE: u8 = 2;
const BGP_MSG_NOTIFICATION: u8 = 3;
const BGP_MSG_KEEPALIVE: u8 = 4;

const ATTR_FLAG_TRANSITIVE: u8 = 0x40;
const ATTR_FLAG_OPTIONAL: u8 = 0x80;

const ATTR_ORIGIN: u8 = 1;
const ATTR_AS_PATH: u8 = 2;
const ATTR_NEXT_HOP: u8 = 3;
const ATTR_LOCAL_PREF: u8 = 5;
const ATTR_MP_REACH_NLRI: u8 = 14;
const ATTR_MP_UNREACH_NLRI: u8 = 15;

const AFI_IPV6: u16 = 2;
const SAFI_UNICAST: u8 = 1;

/// Decoded or outgoing RFC 4271 + RFC 4760 BGP-4 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BgpMessage {
    Open {
        version: u8,
        my_asn: u32,
        hold_time: u16,
        router_id: Ipv4Addr,
    },
    Keepalive,
    Update(BgpUpdate),
    Notification {
        error_code: u8,
        error_subcode: u8,
        data: Vec<u8>,
    },
}

/// Structured BGP-4 `UPDATE` carrying IPv4 (`NLRI`) and IPv6 (`MP_REACH_NLRI` / `MP_UNREACH_NLRI`)
/// Cloud VLAN Server / Proxy prefixes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpUpdate {
    pub withdrawn_ipv4: Vec<Ipv4Cidr>,
    pub withdrawn_ipv6: Vec<Ipv6Cidr>,
    pub announced_ipv4: Vec<Ipv4Cidr>,
    pub announced_ipv6: Vec<Ipv6Cidr>,
    pub origin_as: u32,
    pub ipv4_next_hop: Option<Ipv4Addr>,
    pub ipv6_next_hop: Option<Ipv6Addr>,
    pub local_pref: Option<u32>,
}

impl BgpMessage {
    /// Serialize this [`BgpMessage`] into an RFC 4271 BGP-4 wire frame.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let body = match self {
            Self::Open {
                version,
                my_asn,
                hold_time,
                router_id,
            } => encode_open_body(*version, *my_asn, *hold_time, *router_id),
            Self::Keepalive => Vec::new(),
            Self::Update(u) => encode_update_body(u)?,
            Self::Notification {
                error_code,
                error_subcode,
                data,
            } => {
                let mut b = Vec::with_capacity(2 + data.len());
                b.push(*error_code);
                b.push(*error_subcode);
                b.extend_from_slice(data);
                b
            }
        };

        let total_len = 19 + body.len();
        if total_len > 4096 {
            return Err(PluginError::TrunkIo(format!(
                "BGP message length {total_len} exceeds 4096-byte RFC 4271 limit"
            )));
        }
        let msg_type = match self {
            Self::Open { .. } => BGP_MSG_OPEN,
            Self::Update(_) => BGP_MSG_UPDATE,
            Self::Notification { .. } => BGP_MSG_NOTIFICATION,
            Self::Keepalive => BGP_MSG_KEEPALIVE,
        };

        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&BGP_MARKER);
        frame.extend_from_slice(&(total_len as u16).to_be_bytes());
        frame.push(msg_type);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Read and decode a single RFC 4271 BGP-4 frame from an async TCP stream.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 19];
        reader
            .read_exact(&mut hdr)
            .await
            .map_err(|e| PluginError::TrunkIo(format!("BGP read header: {e}")))?;
        if hdr[0..16] != BGP_MARKER {
            return Err(PluginError::TrunkIo(
                "invalid BGP-4 16-byte 0xFF marker".to_string(),
            ));
        }
        let total_len = usize::from(u16::from_be_bytes([hdr[16], hdr[17]]));
        if !(19..=4096).contains(&total_len) {
            return Err(PluginError::TrunkIo(format!(
                "invalid BGP-4 frame length {total_len}"
            )));
        }
        let msg_type = hdr[18];
        let mut body = vec![0u8; total_len - 19];
        if !body.is_empty() {
            reader
                .read_exact(&mut body)
                .await
                .map_err(|e| PluginError::TrunkIo(format!("BGP read body: {e}")))?;
        }
        Self::decode_body(msg_type, &body)
    }

    /// Write an encoded BGP-4 frame to an async TCP stream.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let frame = self.encode()?;
        writer
            .write_all(&frame)
            .await
            .map_err(|e| PluginError::TrunkIo(format!("BGP write: {e}")))?;
        writer
            .flush()
            .await
            .map_err(|e| PluginError::TrunkIo(format!("BGP flush: {e}")))?;
        Ok(())
    }

    fn decode_body(msg_type: u8, body: &[u8]) -> Result<Self> {
        match msg_type {
            BGP_MSG_KEEPALIVE => Ok(Self::Keepalive),
            BGP_MSG_NOTIFICATION => {
                if body.len() < 2 {
                    return Err(PluginError::TrunkIo("truncated BGP NOTIFICATION".to_string()));
                }
                Ok(Self::Notification {
                    error_code: body[0],
                    error_subcode: body[1],
                    data: body[2..].to_vec(),
                })
            }
            BGP_MSG_OPEN => decode_open_body(body),
            BGP_MSG_UPDATE => Ok(Self::Update(decode_update_body(body)?)),
            other => Err(PluginError::TrunkIo(format!(
                "unknown BGP-4 message type {other}"
            ))),
        }
    }
}

/// Configuration for `h2c-popd`'s live BGP-4 Cloud VLAN Proxy Speaker.
#[derive(Clone, Debug)]
pub struct BgpSpeakerConfig {
    pub local_asn: u32,
    pub router_id: Ipv4Addr,
    pub peer_addr: SocketAddr,
    pub ipv4_next_hop: Ipv4Addr,
    pub ipv6_next_hop: Option<Ipv6Addr>,
    pub hold_time_secs: u16,
    pub local_pref: Option<u32>,
    /// Public Cloud VLAN Server / Proxy prefixes emitted via BGP whenever this POP is active.
    pub proxy_prefixes: Vec<IpCidr>,
}

enum SpeakerCmd {
    Announce(Vec<IpCidr>),
    Withdraw(Vec<IpCidr>),
}

/// Async handle controlling a live RFC 4271 / RFC 4760 BGP-4 session emitting Cloud VLAN Proxy routes.
#[derive(Clone)]
pub struct BgpProxySpeaker {
    config: Arc<BgpSpeakerConfig>,
    cmd_tx: mpsc::UnboundedSender<SpeakerCmd>,
}

impl BgpProxySpeaker {
    /// Connect to `config.peer_addr`, complete the BGP-4 `OPEN` + `KEEPALIVE` handshake, and
    /// spawn the background session worker.
    pub async fn connect(config: BgpSpeakerConfig) -> Result<(Self, tokio::task::JoinHandle<()>)> {
        let mut stream = TcpStream::connect(config.peer_addr).await.map_err(|e| {
            PluginError::TrunkIo(format!("connect BGP peer {}: {e}", config.peer_addr))
        })?;

        let open_out = BgpMessage::Open {
            version: BGP_VERSION_4,
            my_asn: config.local_asn,
            hold_time: config.hold_time_secs,
            router_id: config.router_id,
        };
        open_out.write_to(&mut stream).await?;

        let peer_open = BgpMessage::read_from(&mut stream).await?;
        let peer_asn = match peer_open {
            BgpMessage::Open {
                version, my_asn, ..
            } if version == BGP_VERSION_4 => my_asn,
            other => {
                return Err(PluginError::TrunkIo(format!(
                    "expected BGP-4 OPEN from peer, got {other:?}"
                )));
            }
        };

        BgpMessage::Keepalive.write_to(&mut stream).await?;
        match BgpMessage::read_from(&mut stream).await? {
            BgpMessage::Keepalive => {
                info!(
                    local_asn = config.local_asn,
                    peer_asn,
                    peer = %config.peer_addr,
                    "BGP-4 session ESTABLISHED for Cloud VLAN server/proxy emission"
                );
            }
            other => {
                return Err(PluginError::TrunkIo(format!(
                    "expected BGP KEEPALIVE from peer, got {other:?}"
                )));
            }
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SpeakerCmd>();
        let cfg_arc = Arc::new(config);
        let worker_cfg = Arc::clone(&cfg_arc);

        let handle = tokio::spawn(async move {
            let ka_interval = Duration::from_secs(u64::from(worker_cfg.hold_time_secs.max(9)) / 3);
            let mut ticker = tokio::time::interval(ka_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if BgpMessage::Keepalive.write_to(&mut stream).await.is_err() {
                            break;
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else { break; };
                        let update = match cmd {
                            SpeakerCmd::Announce(prefixes) => build_update_for_prefixes(&worker_cfg, &prefixes, true),
                            SpeakerCmd::Withdraw(prefixes) => build_update_for_prefixes(&worker_cfg, &prefixes, false),
                        };
                        if let Err(err) = BgpMessage::Update(update).write_to(&mut stream).await {
                            warn!(%err, "BGP UPDATE transmission failed");
                            break;
                        }
                    }
                }
            }
        });

        Ok((
            Self {
                config: cfg_arc,
                cmd_tx,
            },
            handle,
        ))
    }

    /// Emit a `BGP UPDATE` announcing the POP's configured Cloud VLAN Server / Proxy prefixes
    /// (plus any extra opt-in public Cloud VLAN prefixes).
    pub fn announce_cloud_vlan_proxy(&self, extra_prefixes: &[IpCidr]) {
        let mut all = self.config.proxy_prefixes.clone();
        for p in extra_prefixes {
            if !all.contains(p) {
                all.push(*p);
            }
        }
        if !all.is_empty() {
            debug!(
                asn = self.config.local_asn,
                count = all.len(),
                "emitting BGP UPDATE announcing Cloud VLAN server/proxy prefixes"
            );
            let _ = self.cmd_tx.send(SpeakerCmd::Announce(all));
        }
    }

    /// Emit a `BGP UPDATE` withdrawing the POP's Cloud VLAN Server / Proxy prefixes.
    pub fn withdraw_cloud_vlan_proxy(&self, extra_prefixes: &[IpCidr]) {
        let mut all = self.config.proxy_prefixes.clone();
        for p in extra_prefixes {
            if !all.contains(p) {
                all.push(*p);
            }
        }
        if !all.is_empty() {
            let _ = self.cmd_tx.send(SpeakerCmd::Withdraw(all));
        }
    }
}

fn build_update_for_prefixes(
    cfg: &BgpSpeakerConfig,
    prefixes: &[IpCidr],
    is_announce: bool,
) -> BgpUpdate {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for p in prefixes {
        match p {
            IpCidr::V4(c) => v4.push(*c),
            IpCidr::V6(c) => v6.push(*c),
        }
    }
    if is_announce {
        BgpUpdate {
            withdrawn_ipv4: Vec::new(),
            withdrawn_ipv6: Vec::new(),
            announced_ipv4: v4,
            announced_ipv6: v6,
            origin_as: cfg.local_asn,
            ipv4_next_hop: Some(cfg.ipv4_next_hop),
            ipv6_next_hop: cfg.ipv6_next_hop,
            local_pref: cfg.local_pref,
        }
    } else {
        BgpUpdate {
            withdrawn_ipv4: v4,
            withdrawn_ipv6: v6,
            announced_ipv4: Vec::new(),
            announced_ipv6: Vec::new(),
            origin_as: cfg.local_asn,
            ipv4_next_hop: None,
            ipv6_next_hop: None,
            local_pref: None,
        }
    }
}

/// Generate an FRRouting (`frr.conf` / `vtysh`) BGP configuration block emitting the VPN provider's
/// Cloud VLAN Server / Proxy prefixes.
#[must_use]
pub fn render_frrouting_bgp_config(cfg: &BgpSpeakerConfig, peer_asn: u32) -> String {
    let mut out = format!(
        "router bgp {}\n bgp router-id {}\n neighbor {} remote-as {}\n",
        cfg.local_asn,
        cfg.router_id,
        cfg.peer_addr.ip(),
        peer_asn
    );
    let v4_pfxs: Vec<_> = cfg
        .proxy_prefixes
        .iter()
        .filter_map(|p| match p {
            IpCidr::V4(c) => Some(c),
            IpCidr::V6(_) => None,
        })
        .collect();
    if !v4_pfxs.is_empty() {
        out.push_str(" address-family ipv4 unicast\n");
        for p in v4_pfxs {
            out.push_str(&format!("  network {p}\n"));
        }
        out.push_str(&format!("  neighbor {} activate\n exit-address-family\n", cfg.peer_addr.ip()));
    }
    let v6_pfxs: Vec<_> = cfg
        .proxy_prefixes
        .iter()
        .filter_map(|p| match p {
            IpCidr::V6(c) => Some(c),
            IpCidr::V4(_) => None,
        })
        .collect();
    if !v6_pfxs.is_empty() {
        out.push_str(" address-family ipv6 unicast\n");
        for p in v6_pfxs {
            out.push_str(&format!("  network {p}\n"));
        }
        out.push_str(&format!("  neighbor {} activate\n exit-address-family\n", cfg.peer_addr.ip()));
    }
    out
}

// ============================================================================
// RFC 4271 / RFC 4760 / RFC 6793 Wire Encoding & Decoding Helpers
// ============================================================================

fn encode_open_body(version: u8, my_asn: u32, hold_time: u16, router_id: Ipv4Addr) -> Vec<u8> {
    let asn16 = u16::try_from(my_asn).unwrap_or(BGP_AS_TRANS);
    // Capabilities: MP-BGP IPv4 Unicast (cap 1, len 4), MP-BGP IPv6 Unicast (cap 1, len 4), 4-byte ASN (cap 65, len 4)
    let mut caps = Vec::with_capacity(18);
    // Cap 1: IPv4 Unicast
    caps.extend_from_slice(&[1, 4, 0, 1, 0, 1]);
    // Cap 1: IPv6 Unicast
    caps.extend_from_slice(&[1, 4, 0, 2, 0, 1]);
    // Cap 65: 4-Octet ASN
    caps.push(65);
    caps.push(4);
    caps.extend_from_slice(&my_asn.to_be_bytes());

    let mut opt_params = Vec::with_capacity(2 + caps.len());
    opt_params.push(2); // Parameter Type 2 = Capabilities (RFC 5492)
    opt_params.push(caps.len() as u8);
    opt_params.extend_from_slice(&caps);

    let mut body = Vec::with_capacity(10 + opt_params.len());
    body.push(version);
    body.extend_from_slice(&asn16.to_be_bytes());
    body.extend_from_slice(&hold_time.to_be_bytes());
    body.extend_from_slice(&router_id.octets());
    body.push(opt_params.len() as u8);
    body.extend_from_slice(&opt_params);
    body
}

fn decode_open_body(body: &[u8]) -> Result<BgpMessage> {
    if body.len() < 10 {
        return Err(PluginError::TrunkIo("truncated BGP OPEN body".to_string()));
    }
    let version = body[0];
    let mut my_asn = u32::from(u16::from_be_bytes([body[1], body[2]]));
    let hold_time = u16::from_be_bytes([body[3], body[4]]);
    let router_id = Ipv4Addr::new(body[5], body[6], body[7], body[8]);
    let opt_len = usize::from(body[9]);
    if body.len() < 10 + opt_len {
        return Err(PluginError::TrunkIo("truncated BGP OPEN options".to_string()));
    }

    // Parse Capability 65 (4-byte ASN) if present
    let opts = &body[10..10 + opt_len];
    let mut pos = 0;
    while pos + 2 <= opts.len() {
        let ptype = opts[pos];
        let plen = usize::from(opts[pos + 1]);
        pos += 2;
        if pos + plen > opts.len() {
            break;
        }
        if ptype == 2 {
            let caps = &opts[pos..pos + plen];
            let mut cpos = 0;
            while cpos + 2 <= caps.len() {
                let ccode = caps[cpos];
                let clen = usize::from(caps[cpos + 1]);
                cpos += 2;
                if cpos + clen > caps.len() {
                    break;
                }
                if ccode == 65 && clen == 4 {
                    my_asn = u32::from_be_bytes([
                        caps[cpos],
                        caps[cpos + 1],
                        caps[cpos + 2],
                        caps[cpos + 3],
                    ]);
                }
                cpos += clen;
            }
        }
        pos += plen;
    }

    Ok(BgpMessage::Open {
        version,
        my_asn,
        hold_time,
        router_id,
    })
}

fn encode_update_body(u: &BgpUpdate) -> Result<Vec<u8>> {
    let mut withdrawn_bytes = Vec::new();
    for pfx in &u.withdrawn_ipv4 {
        encode_ipv4_nlri(pfx, &mut withdrawn_bytes);
    }

    let mut attrs = Vec::new();
    let has_announcements = !u.announced_ipv4.is_empty() || !u.announced_ipv6.is_empty();
    if has_announcements {
        // ORIGIN = IGP (0)
        write_attr(ATTR_FLAG_TRANSITIVE, ATTR_ORIGIN, &[0], &mut attrs);

        // AS_PATH (4-byte ASN AS_SEQUENCE of length 1)
        let mut as_path = Vec::with_capacity(6);
        as_path.push(2); // AS_SEQUENCE
        as_path.push(1); // 1 ASN
        as_path.extend_from_slice(&u.origin_as.to_be_bytes());
        write_attr(ATTR_FLAG_TRANSITIVE, ATTR_AS_PATH, &as_path, &mut attrs);

        if let Some(lp) = u.local_pref {
            write_attr(
                ATTR_FLAG_TRANSITIVE,
                ATTR_LOCAL_PREF,
                &lp.to_be_bytes(),
                &mut attrs,
            );
        }
    }

    if !u.announced_ipv4.is_empty() {
        let nh = u.ipv4_next_hop.ok_or_else(|| {
            PluginError::TrunkIo("BGP UPDATE with IPv4 NLRI requires ipv4_next_hop".to_string())
        })?;
        write_attr(ATTR_FLAG_TRANSITIVE, ATTR_NEXT_HOP, &nh.octets(), &mut attrs);
    }

    if !u.announced_ipv6.is_empty() {
        let nh6 = u.ipv6_next_hop.ok_or_else(|| {
            PluginError::TrunkIo(
                "BGP UPDATE with IPv6 MP_REACH_NLRI requires ipv6_next_hop".to_string(),
            )
        })?;
        let mut mp = Vec::new();
        mp.extend_from_slice(&AFI_IPV6.to_be_bytes());
        mp.push(SAFI_UNICAST);
        mp.push(16); // 16-byte global IPv6 next-hop
        mp.extend_from_slice(&nh6.octets());
        mp.push(0); // Reserved
        for pfx6 in &u.announced_ipv6 {
            encode_ipv6_nlri(pfx6, &mut mp);
        }
        write_attr(ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, &mp, &mut attrs);
    }

    if !u.withdrawn_ipv6.is_empty() {
        let mut unreach = Vec::new();
        unreach.extend_from_slice(&AFI_IPV6.to_be_bytes());
        unreach.push(SAFI_UNICAST);
        for pfx6 in &u.withdrawn_ipv6 {
            encode_ipv6_nlri(pfx6, &mut unreach);
        }
        write_attr(
            ATTR_FLAG_OPTIONAL,
            ATTR_MP_UNREACH_NLRI,
            &unreach,
            &mut attrs,
        );
    }

    let mut nlri_bytes = Vec::new();
    for pfx in &u.announced_ipv4 {
        encode_ipv4_nlri(pfx, &mut nlri_bytes);
    }

    let mut body = Vec::with_capacity(4 + withdrawn_bytes.len() + attrs.len() + nlri_bytes.len());
    body.extend_from_slice(&(withdrawn_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&withdrawn_bytes);
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(&attrs);
    body.extend_from_slice(&nlri_bytes);
    Ok(body)
}

fn decode_update_body(body: &[u8]) -> Result<BgpUpdate> {
    if body.len() < 4 {
        return Err(PluginError::TrunkIo("truncated BGP UPDATE".to_string()));
    }
    let wlen = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if body.len() < 2 + wlen + 2 {
        return Err(PluginError::TrunkIo(
            "truncated BGP UPDATE withdrawn routes".to_string(),
        ));
    }
    let withdrawn_ipv4 = decode_ipv4_nlri_list(&body[2..2 + wlen])?;

    let alen_pos = 2 + wlen;
    let alen = usize::from(u16::from_be_bytes([body[alen_pos], body[alen_pos + 1]]));
    let attr_start = alen_pos + 2;
    if body.len() < attr_start + alen {
        return Err(PluginError::TrunkIo(
            "truncated BGP UPDATE path attributes".to_string(),
        ));
    }
    let attrs = &body[attr_start..attr_start + alen];
    let announced_ipv4 = decode_ipv4_nlri_list(&body[attr_start + alen..])?;

    let mut origin_as = 0u32;
    let mut ipv4_next_hop = None;
    let mut ipv6_next_hop = None;
    let mut local_pref = None;
    let mut announced_ipv6 = Vec::new();
    let mut withdrawn_ipv6 = Vec::new();

    let mut pos = 0;
    while pos + 2 <= attrs.len() {
        let flags = attrs[pos];
        let code = attrs[pos + 1];
        pos += 2;
        let ext_len = (flags & 0x10) != 0;
        let len = if ext_len {
            if pos + 2 > attrs.len() {
                break;
            }
            let l = usize::from(u16::from_be_bytes([attrs[pos], attrs[pos + 1]]));
            pos += 2;
            l
        } else {
            if pos >= attrs.len() {
                break;
            }
            let l = usize::from(attrs[pos]);
            pos += 1;
            l
        };
        if pos + len > attrs.len() {
            break;
        }
        let val = &attrs[pos..pos + len];
        pos += len;

        match code {
            ATTR_AS_PATH if val.len() >= 6 && val[1] >= 1 => {
                origin_as = u32::from_be_bytes([val[2], val[3], val[4], val[5]]);
            }
            ATTR_NEXT_HOP if val.len() == 4 => {
                ipv4_next_hop = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            ATTR_LOCAL_PREF if val.len() == 4 => {
                local_pref = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            ATTR_MP_REACH_NLRI if val.len() >= 5 => {
                let afi = u16::from_be_bytes([val[0], val[1]]);
                let nh_len = usize::from(val[3]);
                if afi == AFI_IPV6 && val.len() >= 4 + nh_len + 1 {
                    if nh_len >= 16 {
                        let octets: [u8; 16] = val[4..20].try_into().expect("16 bytes");
                        ipv6_next_hop = Some(Ipv6Addr::from(octets));
                    }
                    announced_ipv6 = decode_ipv6_nlri_list(&val[4 + nh_len + 1..])?;
                }
            }
            ATTR_MP_UNREACH_NLRI if val.len() >= 3 => {
                let afi = u16::from_be_bytes([val[0], val[1]]);
                if afi == AFI_IPV6 {
                    withdrawn_ipv6 = decode_ipv6_nlri_list(&val[3..])?;
                }
            }
            _ => {}
        }
    }

    Ok(BgpUpdate {
        withdrawn_ipv4,
        withdrawn_ipv6,
        announced_ipv4,
        announced_ipv6,
        origin_as,
        ipv4_next_hop,
        ipv6_next_hop,
        local_pref,
    })
}

fn write_attr(flags: u8, code: u8, val: &[u8], out: &mut Vec<u8>) {
    if val.len() > 255 {
        out.push(flags | 0x10);
        out.push(code);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    } else {
        out.push(flags);
        out.push(code);
        out.push(val.len() as u8);
    }
    out.extend_from_slice(val);
}

fn encode_ipv4_nlri(pfx: &Ipv4Cidr, out: &mut Vec<u8>) {
    let nbytes = usize::from(pfx.prefix_len).div_ceil(8);
    out.push(pfx.prefix_len);
    out.extend_from_slice(&pfx.addr.octets()[..nbytes]);
}

fn encode_ipv6_nlri(pfx: &Ipv6Cidr, out: &mut Vec<u8>) {
    let nbytes = usize::from(pfx.prefix_len).div_ceil(8);
    out.push(pfx.prefix_len);
    out.extend_from_slice(&pfx.addr.octets()[..nbytes]);
}

fn decode_ipv4_nlri_list(buf: &[u8]) -> Result<Vec<Ipv4Cidr>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let plen = buf[pos];
        pos += 1;
        let nbytes = usize::from(plen).div_ceil(8);
        if plen > 32 || pos + nbytes > buf.len() {
            return Err(PluginError::TrunkIo("malformed BGP IPv4 NLRI".to_string()));
        }
        let mut octets = [0u8; 4];
        octets[..nbytes].copy_from_slice(&buf[pos..pos + nbytes]);
        pos += nbytes;
        out.push(Ipv4Cidr::new(Ipv4Addr::from(octets), plen)?);
    }
    Ok(out)
}

fn decode_ipv6_nlri_list(buf: &[u8]) -> Result<Vec<Ipv6Cidr>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let plen = buf[pos];
        pos += 1;
        let nbytes = usize::from(plen).div_ceil(8);
        if plen > 128 || pos + nbytes > buf.len() {
            return Err(PluginError::TrunkIo("malformed BGP IPv6 NLRI".to_string()));
        }
        let mut octets = [0u8; 16];
        octets[..nbytes].copy_from_slice(&buf[pos..pos + nbytes]);
        pos += nbytes;
        out.push(Ipv6Cidr::new(Ipv6Addr::from(octets), plen)?);
    }
    Ok(out)
}
