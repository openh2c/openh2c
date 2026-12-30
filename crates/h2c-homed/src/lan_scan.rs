//! Cross-Platform Local LAN Device Discovery (`arp` + DHCP Leases + Collision-Free `NETMAP` DNS).
//!
//! Because Layer 2 ARP and link-local mDNS (`*.local`) cannot cross a routed Layer 3 VPN tunnel,
//! `h2c-homed` runs this scanner directly on the **home PC or H2C router** (which *is* on the home
//! L2 LAN). It merges:
//! - Linux `/proc/net/arp`
//! - OpenWrt / `dnsmasq` DHCP lease files (`/tmp/dhcp.leases`, `/var/lib/misc/dnsmasq.leases`)
//! - macOS / BSD and Windows `arp -a` output
//!
//! Each discovered device gets:
//! - Normalized lowercase colon-separated MAC (`aa:bb:cc:dd:ee:ff`)
//! - Optional hostname alias (`<sanitized>.home.arpa`)
//! - Optional **collision-free 1:1 `NETMAP` virtual IPv4** derived from the Cloud VLAN `/24`
//!   (e.g. `192.168.1.50` -> `10.200.42.50`) so remote clients on a hotel `192.168.1.0/24` Wi-Fi
//!   can reach home LAN devices without subnet collisions or client-side H2C software.

use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    path::Path,
    process::Command,
};

use serde::{Deserialize, Serialize};

/// Default OpenWrt / Linux `dnsmasq` DHCP lease file paths inspected automatically.
pub const DEFAULT_DHCP_LEASE_PATHS: &[&str] = &[
    "/tmp/dhcp.leases",
    "/var/lib/misc/dnsmasq.leases",
    "/var/lib/dnsmasq/dnsmasq.leases",
];

/// A discovered device currently visible on the home router/server's local L2 LAN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredLanDevice {
    pub ip_address: Ipv4Addr,
    /// Collision-free 1:1 `NETMAP` IPv4 inside the Cloud VLAN `/24` (same last octet as `ip_address`).
    pub netmap_ipv4: Option<Ipv4Addr>,
    pub mac_address: String,
    pub hostname: Option<String>,
    /// Unicast DNS name served inside the Cloud VLAN (`<hostname>.home.arpa`).
    pub dns_name: Option<String>,
    pub interface: Option<String>,
    /// Data source(s) that reported this entry (`"arp"`, `"dhcp"`, `"arp+dhcp"`).
    pub source: String,
    pub reachable: bool,
}

/// Snapshot returned by `GET /v1/lan/devices` and `:9801` `GET /api/panel/lan/devices`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDevicesSnapshot {
    pub cloud_vlan_prefix_24: String,
    pub device_count: usize,
    pub devices: Vec<DiscoveredLanDevice>,
}

/// Parse Linux `/proc/net/arp` text into raw `(ip, mac, interface, active)` tuples.
#[must_use]
pub fn parse_linux_proc_arp(content: &str) -> Vec<(Ipv4Addr, String, Option<String>, bool)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let flags_hex = cols[2].trim_start_matches("0x").trim_start_matches("0X");
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        let Some(mac) = normalize_mac(cols[3]) else {
            continue;
        };
        if mac == "00:00:00:00:00:00" {
            continue;
        }
        let iface = Some(cols[5].to_string());
        // ATF_COM (0x2) indicates a completed ARP entry
        let active = (flags & 0x2) != 0;
        out.push((ip, mac, iface, active));
    }
    out
}

/// Parse `dnsmasq` / OpenWrt DHCP lease lines (`<expiry> <mac> <ip> <hostname> <client_id>`).
#[must_use]
pub fn parse_dnsmasq_leases(content: &str) -> Vec<(Ipv4Addr, String, Option<String>)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some(mac) = normalize_mac(cols[1]) else {
            continue;
        };
        let Ok(ip) = cols[2].parse::<Ipv4Addr>() else {
            continue;
        };
        let raw_host = cols[3].trim();
        let hostname = if raw_host.is_empty() || raw_host == "*" {
            None
        } else {
            sanitize_hostname_label(raw_host)
        };
        out.push((ip, mac, hostname));
    }
    out
}

/// Parse macOS/BSD (`? (192.168.1.50) at aa:bb:cc:dd:ee:ff on en0 ...`) and Windows
/// (`  192.168.1.50   aa-bb-cc-dd-ee-ff   dynamic`) `arp -a` output.
#[must_use]
pub fn parse_arp_a_output(content: &str) -> Vec<(Ipv4Addr, String, Option<String>, bool)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // macOS / BSD style: `hostname-or-? (192.168.1.50) at aa:bb:cc:dd:ee:ff on en0 ...`
        if let (Some(lp), Some(rp)) = (trimmed.find('('), trimmed.find(')'))
            && lp < rp
            && let Ok(ip) = trimmed[lp + 1..rp].parse::<Ipv4Addr>()
            && let Some(at_pos) = trimmed[rp..].find(" at ")
        {
            let after_at = trimmed[rp + at_pos + 4..].trim();
            let mut parts = after_at.split_whitespace();
            if let Some(mac_tok) = parts.next()
                && let Some(mac) = normalize_mac(mac_tok)
                && mac != "00:00:00:00:00:00"
            {
                let iface = after_at
                    .find(" on ")
                    .and_then(|idx| after_at[idx + 4..].split_whitespace().next())
                    .map(ToString::to_string);
                out.push((ip, mac, iface, true));
                continue;
            }
        }

        // Windows style: `192.168.1.50   aa-bb-cc-dd-ee-ff   dynamic`
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 3
            && let Ok(ip) = cols[0].parse::<Ipv4Addr>()
            && let Some(mac) = normalize_mac(cols[1])
            && mac != "00:00:00:00:00:00"
        {
            let kind = cols[2].to_ascii_lowercase();
            let active = kind == "dynamic" || kind == "static";
            out.push((ip, mac, None, active));
        }
    }
    out
}

/// Merge ARP entries and DHCP leases into a sorted list of [`DiscoveredLanDevice`]s with
/// collision-free 1:1 `NETMAP` IPv4 mappings derived from `cloud_vlan_ipv4`'s `/24` prefix.
#[must_use]
pub fn merge_lan_devices(
    arp_entries: Vec<(Ipv4Addr, String, Option<String>, bool)>,
    dhcp_entries: Vec<(Ipv4Addr, String, Option<String>)>,
    cloud_vlan_ipv4: Ipv4Addr,
) -> Vec<DiscoveredLanDevice> {
    let mut by_ip: BTreeMap<Ipv4Addr, DiscoveredLanDevice> = BTreeMap::new();
    let vlan_octets = cloud_vlan_ipv4.octets();

    let compute_netmap = |ip: Ipv4Addr| -> Option<Ipv4Addr> {
        let o = ip.octets();
        // Skip multicast, broadcast, loopback, and network `.0` / `.255`
        if ip.is_loopback() || ip.is_multicast() || o[3] == 0 || o[3] == 255 {
            return None;
        }
        Some(Ipv4Addr::new(vlan_octets[0], vlan_octets[1], vlan_octets[2], o[3]))
    };

    for (ip, mac, iface, active) in arp_entries {
        if ip.is_multicast() || ip.is_broadcast() || ip.is_loopback() {
            continue;
        }
        by_ip.insert(
            ip,
            DiscoveredLanDevice {
                ip_address: ip,
                netmap_ipv4: compute_netmap(ip),
                mac_address: mac,
                hostname: None,
                dns_name: None,
                interface: iface,
                source: "arp".to_string(),
                reachable: active,
            },
        );
    }

    for (ip, mac, host) in dhcp_entries {
        let dns_name = host.as_ref().map(|h| format!("{h}.home.arpa"));
        if let Some(existing) = by_ip.get_mut(&ip) {
            if existing.hostname.is_none() {
                existing.hostname = host;
                existing.dns_name = dns_name;
            }
            existing.source = "arp+dhcp".to_string();
        } else {
            by_ip.insert(
                ip,
                DiscoveredLanDevice {
                    ip_address: ip,
                    netmap_ipv4: compute_netmap(ip),
                    mac_address: mac,
                    hostname: host,
                    dns_name,
                    interface: None,
                    source: "dhcp".to_string(),
                    reachable: false,
                },
            );
        }
    }

    by_ip.into_values().collect()
}

/// Scan the local host's ARP table and DHCP lease files (Linux `/proc/net/arp`, OpenWrt
/// `dnsmasq.leases`, or macOS/Windows `arp -a`).
#[must_use]
pub fn discover_local_lan_devices(cloud_vlan_ipv4: Ipv4Addr) -> LanDevicesSnapshot {
    let mut arp_entries = Vec::new();
    if let Ok(proc_arp) = std::fs::read_to_string("/proc/net/arp") {
        arp_entries = parse_linux_proc_arp(&proc_arp);
    } else if let Ok(output) = Command::new("arp").arg("-a").output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        arp_entries = parse_arp_a_output(&stdout);
    }

    let mut dhcp_entries = Vec::new();
    for lease_path in DEFAULT_DHCP_LEASE_PATHS {
        if Path::new(lease_path).exists()
            && let Ok(text) = std::fs::read_to_string(lease_path)
        {
            dhcp_entries.extend(parse_dnsmasq_leases(&text));
        }
    }

    let devices = merge_lan_devices(arp_entries, dhcp_entries, cloud_vlan_ipv4);
    let vo = cloud_vlan_ipv4.octets();
    LanDevicesSnapshot {
        cloud_vlan_prefix_24: format!("{}.{}.{}.0/24", vo[0], vo[1], vo[2]),
        device_count: devices.len(),
        devices,
    }
}

/// Normalize a MAC address in `:` or `-` form (including macOS single-digit octets like `a:b:c:d:e:f`)
/// into lowercase `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn normalize_mac(raw: &str) -> Option<String> {
    let cleaned = raw.trim().replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        bytes[idx] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// Sanitize a DHCP hostname into a valid RFC 1123 lowercase DNS label.
#[must_use]
pub fn sanitize_hostname_label(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_arp_and_merges_dnsmasq_leases_with_netmap() {
        let arp_text = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.50     0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan
192.168.1.60     0x1         0x0         00:00:00:00:00:00     *        br-lan
192.168.1.75     0x1         0x2         AA-BB-CC-DD-EE-02     *        eth0
";
        let leases_text = "\
1800000000 aa:bb:cc:dd:ee:01 192.168.1.50 RaspberryPi_NAS 01:aa:bb
1800000000 aa:bb:cc:dd:ee:03 192.168.1.80 Home-Printer *
1800000000 aa:bb:cc:dd:ee:04 192.168.1.90 * *
";
        let arp = parse_linux_proc_arp(arp_text);
        assert_eq!(arp.len(), 2);

        let dhcp = parse_dnsmasq_leases(leases_text);
        assert_eq!(dhcp.len(), 3);

        let merged = merge_lan_devices(arp, dhcp, Ipv4Addr::new(10, 200, 42, 1));
        assert_eq!(merged.len(), 4);

        let pi = merged.iter().find(|d| d.ip_address == Ipv4Addr::new(192, 168, 1, 50)).unwrap();
        assert_eq!(pi.source, "arp+dhcp");
        assert_eq!(pi.hostname.as_deref(), Some("raspberrypi-nas"));
        assert_eq!(pi.dns_name.as_deref(), Some("raspberrypi-nas.home.arpa"));
        assert_eq!(pi.netmap_ipv4, Some(Ipv4Addr::new(10, 200, 42, 50)));
        assert!(pi.reachable);

        let printer = merged.iter().find(|d| d.ip_address == Ipv4Addr::new(192, 168, 1, 80)).unwrap();
        assert_eq!(printer.source, "dhcp");
        assert_eq!(printer.dns_name.as_deref(), Some("home-printer.home.arpa"));
        assert!(!printer.reachable);
    }

    #[test]
    fn parses_macos_and_windows_arp_a_outputs() {
        let macos = "? (192.168.1.20) at a:b:c:1:2:3 on en0 ifscope [ethernet]\n";
        let m = parse_arp_a_output(macos);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].0, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(m[0].1, "0a:0b:0c:01:02:03");
        assert_eq!(m[0].2.as_deref(), Some("en0"));

        let windows = "  192.168.1.33          10-20-30-40-50-60     dynamic\n";
        let w = parse_arp_a_output(windows);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].0, Ipv4Addr::new(192, 168, 1, 33));
        assert_eq!(w[0].1, "10:20:30:40:50:60");
        assert!(w[0].3);
    }
}
