//! Safe, zero-`unsafe` IPv4 (RFC 791) and IPv6 (RFC 8200) packet header parser and test packet builder
//! for the H2C Cloud VLAN server switch and L3/L4 capability firewall.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use h2c_core::{TrafficFlow, TransportProto};

use crate::error::{PluginError, Result};

/// Parsed L3/L4 metadata extracted from a raw IPv4 or IPv6 packet entering a VPN server tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedIpHeader {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub protocol: TransportProto,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
}

impl ParsedIpHeader {
    /// Convert into an `h2c-core` [`TrafficFlow`] for [`h2c_core::VlanMembershipCert::authorize_flow`].
    #[must_use]
    pub fn to_traffic_flow(&self) -> TrafficFlow {
        TrafficFlow {
            destination_ip: self.destination_ip,
            protocol: self.protocol,
            destination_port: self.destination_port,
        }
    }
}

/// Inspect a raw IPv4 or IPv6 packet and extract its L3 addresses, L4 protocol, and TCP/UDP ports.
pub fn inspect_ip_packet(pkt: &[u8]) -> Result<ParsedIpHeader> {
    if pkt.is_empty() {
        return Err(PluginError::MalformedPacket("empty IP packet"));
    }
    let version = pkt[0] >> 4;
    match version {
        4 => parse_ipv4(pkt),
        6 => parse_ipv6(pkt),
        _ => Err(PluginError::MalformedPacket(
            "unsupported IP version (expected IPv4 or IPv6)",
        )),
    }
}

fn parse_ipv4(pkt: &[u8]) -> Result<ParsedIpHeader> {
    if pkt.len() < 20 {
        return Err(PluginError::MalformedPacket("IPv4 packet shorter than 20 bytes"));
    }
    let ihl_bytes = usize::from(pkt[0] & 0x0f) * 4;
    if ihl_bytes < 20 || pkt.len() < ihl_bytes {
        return Err(PluginError::MalformedPacket("invalid IPv4 IHL header length"));
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl_bytes || pkt.len() < total_len {
        return Err(PluginError::MalformedPacket("truncated IPv4 total_length"));
    }

    let proto_num = pkt[9];
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;

    let (protocol, ports) = if frag_offset == 0 {
        parse_l4_ports(proto_num, &pkt[ihl_bytes..total_len])
    } else {
        (map_proto(proto_num), (None, None))
    };

    Ok(ParsedIpHeader {
        source_ip: IpAddr::V4(src),
        destination_ip: IpAddr::V4(dst),
        protocol,
        source_port: ports.0,
        destination_port: ports.1,
    })
}

fn parse_ipv6(pkt: &[u8]) -> Result<ParsedIpHeader> {
    if pkt.len() < 40 {
        return Err(PluginError::MalformedPacket("IPv6 packet shorter than 40 bytes"));
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    if pkt.len() < 40 + payload_len {
        return Err(PluginError::MalformedPacket("truncated IPv6 payload_length"));
    }
    let next_header = pkt[6];
    let src_octets: [u8; 16] = pkt[8..24].try_into().expect("16 bytes");
    let dst_octets: [u8; 16] = pkt[24..40].try_into().expect("16 bytes");
    let (protocol, ports) = parse_l4_ports(next_header, &pkt[40..40 + payload_len]);

    Ok(ParsedIpHeader {
        source_ip: IpAddr::V6(Ipv6Addr::from(src_octets)),
        destination_ip: IpAddr::V6(Ipv6Addr::from(dst_octets)),
        protocol,
        source_port: ports.0,
        destination_port: ports.1,
    })
}

fn map_proto(proto_num: u8) -> TransportProto {
    match proto_num {
        6 => TransportProto::Tcp,
        17 => TransportProto::Udp,
        1 | 58 => TransportProto::Icmp,
        _ => TransportProto::Any,
    }
}

fn parse_l4_ports(proto_num: u8, l4: &[u8]) -> (TransportProto, (Option<u16>, Option<u16>)) {
    let proto = map_proto(proto_num);
    match proto {
        TransportProto::Tcp | TransportProto::Udp if l4.len() >= 4 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            (proto, (Some(sport), Some(dport)))
        }
        _ => (proto, (None, None)),
    }
}

/// Build a valid RFC 791 IPv4 + TCP/UDP header around `app_payload` (useful for synthetic health
/// probes and end-to-end commercial application switching tests).
#[must_use]
pub fn build_ipv4_l4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: TransportProto,
    src_port: u16,
    dst_port: u16,
    app_payload: &[u8],
) -> Vec<u8> {
    let (proto_num, l4_header_len) = match proto {
        TransportProto::Tcp => (6u8, 20usize),
        TransportProto::Udp => (17u8, 8usize),
        TransportProto::Icmp => (1u8, 8usize),
        TransportProto::Any => (253u8, 4usize),
    };
    let total_len = 20 + l4_header_len + app_payload.len();
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = proto_num;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());

    // Compute RFC 1071 IPv4 header checksum
    let mut sum = 0u32;
    for chunk in pkt[0..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    pkt[10..12].copy_from_slice(&checksum.to_be_bytes());

    if l4_header_len >= 4 {
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    }
    if proto == TransportProto::Udp {
        let udp_len = (8 + app_payload.len()) as u16;
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    } else if proto == TransportProto::Tcp {
        pkt[32] = 5 << 4; // Data offset = 5 (20 bytes)
    }

    pkt[20 + l4_header_len..].copy_from_slice(app_payload);
    pkt
}
