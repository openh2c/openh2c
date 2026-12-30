//! `h2c-admin` — VPN Provider Account Provisioning, Server-IP Roster, & Multi-Provider Search CLI.
//!
//! Used by VPN providers to provision customer `#domain` Cloud VLANs (`#my-home`), authorize POPs,
//! bind stock WireGuard/IPsec/OpenVPN client keys, manage advertised VPN server IP addresses, and
//! search `#domain` advertisements across multiple independent VPN providers.

#![forbid(unsafe_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use clap::{Parser, Subcommand, ValueEnum};
use h2c_advd::{AdvdClient, H2cDnsResolver, MultiProviderSearchClient, unix_now};
use h2c_core::{
    AdvertisedVpnServer, CapabilityRule, CloudVlanDescriptor, CloudVlanParams, DelegatedProviderNs,
    DomainCommitment, H2cDomain, IpCidr, Ipv4Cidr, MembershipIssueParams, PopPublicBundle,
    RootIdentity, RootZoneClaim, ShamirRecoveryShare, VlanId, VlanMemberRole, VlanMembershipCert,
    VpnPeerIdentity, VpnTransport,
    cbor::from_cbor_bytes,
};

#[derive(Debug, Parser)]
#[command(name = "h2c-admin", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TransportArg {
    Wireguard,
    Ipsec,
    Openvpn,
}

impl From<TransportArg> for VpnTransport {
    fn from(v: TransportArg) -> Self {
        match v {
            TransportArg::Wireguard => Self::WireGuard,
            TransportArg::Ipsec => Self::IpsecIkev2,
            TransportArg::Openvpn => Self::OpenVpn,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Provision a new customer `#domain` (e.g. `#my-home`) Cloud VLAN and register it on `h2c-advd`.
    ProvisionVlan {
        /// Account domain name (e.g. `#my-home`).
        #[arg(long)]
        domain: String,
        /// Output path for the account's `Ed448 + SLH-DSA-SHAKE-256f` `RootIdentity` secret keyfile.
        #[arg(long)]
        root_key_out: PathBuf,
        /// Output path for the signed `CloudVlanDescriptor` CBOR file.
        #[arg(long)]
        vlan_out: PathBuf,
        /// Optional explicit private IPv4 `/24` Cloud VLAN subnet (defaults to deterministic `10.x.y.0/24`).
        #[arg(long)]
        ipv4_cidr: Option<String>,
        /// Routed home LAN CIDRs reachable behind the customer's home gateway (e.g. `192.168.1.0/24`).
        #[arg(long = "home-lan-cidr")]
        home_lan_cidrs: Vec<String>,
        /// Internal Cloud VLAN DNS server IPs pushed to stock VPN clients.
        #[arg(long = "dns")]
        dns_servers: Vec<IpAddr>,
        /// Validity duration in days.
        #[arg(long, default_value_t = 365)]
        ttl_days: u64,
        /// Optional `h2c-advd` base URL to immediately publish the `CloudVlanDescriptor`.
        #[arg(long)]
        advd_url: Option<String>,
        #[arg(long)]
        provider_secret_hex: Option<String>,
    },

    /// Issue an `OperationalDelegation` authorizing a VPN POP (`h2c-popd`) for a `#domain` Cloud VLAN.
    DelegatePop {
        /// Path to the account's `RootIdentity` secret keyfile.
        #[arg(long)]
        root_key: PathBuf,
        /// Path to the POP's `PopPublicBundle` CBOR file (exported by `h2c-popd --generate-pop-key`).
        #[arg(long)]
        pop_public: PathBuf,
        /// Output path for the signed `OperationalDelegation` CBOR file.
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(long, default_value_t = 90)]
        ttl_days: u64,
    },

    /// Enroll an unmodified WireGuard, IPsec, or OpenVPN client into a `#domain` Cloud VLAN.
    EnrollPeer {
        #[arg(long)]
        root_key: PathBuf,
        #[arg(long)]
        vlan: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        ipv4: Ipv4Addr,
        /// Host index (`1..`) inside the Cloud VLAN's IPv6 `/64` (`1` for home gateway).
        #[arg(long)]
        host_id: u64,
        /// Mark this peer as the customer's `HomeGateway` routing `--lan-cidr` subnets.
        #[arg(long, default_value_t = false)]
        home_gateway: bool,
        #[arg(long = "lan-cidr")]
        lan_cidrs: Vec<String>,
        /// Stock WireGuard client 32-byte public key (64 hex chars).
        #[arg(long)]
        wireguard_pubkey_hex: Option<String>,
        /// Stock IPsec IKEv2 client `IDi` string.
        #[arg(long)]
        ipsec_id: Option<String>,
        /// Stock OpenVPN client X.509 Common Name.
        #[arg(long)]
        openvpn_cn: Option<String>,
        /// Certificate SHA-256 hex digest (required for `--openvpn-cn`, optional for `--ipsec-id`).
        #[arg(long)]
        cert_sha256_hex: Option<String>,
        #[arg(long, default_value_t = 90)]
        ttl_days: u64,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        advd_url: Option<String>,
        #[arg(long)]
        provider_secret_hex: Option<String>,
    },

    /// Add a public VPN Server IP address to a VPN provider's `h2c-advd` advertisement list.
    AddServerIp {
        #[arg(long)]
        advd_url: String,
        #[arg(long)]
        provider_secret_hex: Option<String>,
        #[arg(long, value_enum)]
        transport: TransportArg,
        #[arg(long)]
        ip: IpAddr,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        server_public_id: Option<String>,
        #[arg(long)]
        region: Option<String>,
    },

    /// List all VPN Server IP addresses currently advertised by a VPN provider's `h2c-advd`.
    ListServerIps {
        #[arg(long)]
        advd_url: String,
    },

    /// Search `#domain` advertisements across multiple VPN providers simultaneously (commercial app discovery).
    SearchDomain {
        /// Target H2C domain (e.g. `#my-home`).
        #[arg(long)]
        domain: String,
        /// One or more VPN providers' `h2c-advd` URLs to query in parallel.
        #[arg(long = "advd-url", required = true)]
        advd_urls: Vec<String>,
        /// Optional pinned 64-hex `VlanId` to enforce cryptographic root-key pinning across providers.
        #[arg(long)]
        expected_vlan_id: Option<String>,
    },

    /// Globally register an extensionless `#domain` (e.g. `#my-home`) in the H2C Root Zone Transparency Log
    /// with `NS` delegations to one or more VPN providers' authoritative DNS servers.
    RegisterRootDomain {
        /// Extensionless `#domain` (e.g. `#my-home`).
        #[arg(long)]
        domain: String,
        /// Path to `#my-home`'s `RootIdentity` secret keyfile.
        #[arg(long)]
        root_key: PathBuf,
        /// H2C Root Zone server URL (`http://...`).
        #[arg(long)]
        root_advd_url: String,
        /// Delegated VPN provider DNS spec (`<ns_hostname>=<ip:port>`, e.g. `ns1.provider-a=198.51.100.2:53`), repeatable.
        #[arg(long = "delegate-ns", required = true)]
        delegate_ns: Vec<String>,
        #[arg(long, default_value_t = 1)]
        sequence: u64,
        #[arg(long, default_value_t = 365)]
        ttl_days: u64,
        /// Optional 32-byte (64-hex) registrar secret to sign `X-H2C-Registrar-Token`
        /// and submit to `PUT /v1/domains/claims` (required by `https://api.openh2c.org`).
        #[arg(long, env = "OPENH2C_REGISTRAR_SECRET_HEX")]
        registrar_secret_hex: Option<String>,
        /// Optional registrar identifier embedded in the signed `RootZoneClaim` / auth token.
        #[arg(long, default_value = "h2c-admin")]
        registrar_id: String,
    },

    /// Compute the local zero-knowledge `BLAKE3` commitment hash for `#domain` (e.g. `#my-home`).
    DomainCommitment {
        /// Extensionless `#domain` (e.g. `#my-home`).
        #[arg(long)]
        domain: String,
    },

    /// Iteratively resolve an extensionless `#domain` (`#my-home`) purely over RFC 1035 DNS packets
    /// via an opt-in H2C Root DNS Server (`UDP/TCP 53`).
    ResolveDns {
        /// Extensionless `#domain` (e.g. `#my-home`).
        #[arg(long)]
        domain: String,
        /// One or more H2C Root DNS Server socket addresses (`<ip>:<port>`).
        #[arg(long = "root-dns", required = true)]
        root_dns: Vec<SocketAddr>,
    },

    /// Generate a fresh `RootIdentity` keyfile backed by a 24-word zero-knowledge recovery mnemonic.
    GenerateMnemonicKey {
        /// Output path for the `RootIdentity` secret CBOR keyfile.
        #[arg(long)]
        out: PathBuf,
    },

    /// Deterministically recover a `RootIdentity` keyfile from its 24-word recovery mnemonic phrase.
    RecoverMnemonicKey {
        /// 24-word recovery mnemonic phrase (quoted string).
        #[arg(long)]
        phrase: String,
        /// Output path for the recovered `RootIdentity` secret CBOR keyfile.
        #[arg(long)]
        out: PathBuf,
    },

    /// Split an existing `RootIdentity` keyfile into `K-of-N` Shamir Secret Sharing recovery shares.
    SplitShamir {
        /// Path to the existing `RootIdentity` secret CBOR keyfile.
        #[arg(long)]
        root_key: PathBuf,
        /// Minimum threshold K required to recover (`2..=total`).
        #[arg(long, default_value_t = 2)]
        threshold: u8,
        /// Total shares N to mint (`threshold..=255`).
        #[arg(long, default_value_t = 3)]
        total: u8,
        #[arg(long, default_value = "#my-home RootIdentity")]
        label: String,
    },

    /// Reconstruct a `RootIdentity` keyfile from at least `K` compact `h2c-share1-...` Shamir shares.
    RecoverShamir {
        /// Repeatable `--share h2c-share1-...` arguments (at least K shares).
        #[arg(long = "share", required = true)]
        shares: Vec<String>,
        /// Output path for the reconstructed `RootIdentity` secret CBOR keyfile.
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let cli = Cli::parse();
    let now = unix_now();

    match cli.command {
        Command::ProvisionVlan {
            domain,
            root_key_out,
            vlan_out,
            ipv4_cidr,
            home_lan_cidrs,
            dns_servers,
            ttl_days,
            advd_url,
            provider_secret_hex,
        } => {
            let domain = H2cDomain::parse_normalized(&domain).map_err(|e| e.to_string())?;
            let parsed_v4 = ipv4_cidr
                .map(|s| s.parse::<Ipv4Cidr>())
                .transpose()
                .map_err(|e| e.to_string())?;
            let routed_home_cidrs = home_lan_cidrs
                .iter()
                .map(|s| s.parse::<IpCidr>())
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;

            let root = RootIdentity::generate().map_err(|e| e.to_string())?;
            let vlan = CloudVlanDescriptor::issue(
                &root,
                CloudVlanParams {
                    domain: domain.clone(),
                    ipv4_cidr: parsed_v4,
                    routed_home_cidrs,
                    dns_servers,
                    epoch: 1,
                    issued_at_unix: now,
                    expires_at_unix: now + ttl_days * 86_400,
                },
            )
            .map_err(|e| e.to_string())?;

            tokio::fs::write(&root_key_out, root.to_secret_cbor().map_err(|e| e.to_string())?)
                .await
                .map_err(|e| format!("write {}: {e}", root_key_out.display()))?;
            tokio::fs::write(&vlan_out, vlan.to_cbor().map_err(|e| e.to_string())?)
                .await
                .map_err(|e| format!("write {}: {e}", vlan_out.display()))?;

            if let Some(url) = &advd_url {
                let client = build_advd_client(url, provider_secret_hex.as_deref())?;
                client
                    .register_vlan(&vlan)
                    .await
                    .map_err(|e| format!("register VLAN on {url}: {e}"))?;
            }

            println!("Domain:      {domain}");
            println!("VlanId:      {}", vlan.payload.vlan_id);
            println!("IPv4 VLAN:   {}", vlan.payload.ipv4_cidr);
            println!("IPv6 Prefix: {}", vlan.payload.ipv6_prefix);
            Ok(())
        }

        Command::DelegatePop {
            root_key,
            pop_public,
            out,
            epoch,
            ttl_days,
        } => {
            let root_bytes = tokio::fs::read(&root_key)
                .await
                .map_err(|e| format!("read {}: {e}", root_key.display()))?;
            let root = RootIdentity::from_secret_cbor(&root_bytes).map_err(|e| e.to_string())?;

            let pub_bytes = tokio::fs::read(&pop_public)
                .await
                .map_err(|e| format!("read {}: {e}", pop_public.display()))?;
            let bundle: PopPublicBundle = from_cbor_bytes(&pub_bytes).map_err(|e| e.to_string())?;

            let delegation = root
                .delegate_pop_public_keys(
                    bundle.pop_id.clone(),
                    bundle.signing_pk,
                    bundle.kem_pk,
                    epoch,
                    now,
                    now + ttl_days * 86_400,
                )
                .map_err(|e| e.to_string())?;

            tokio::fs::write(&out, delegation.to_cbor().map_err(|e| e.to_string())?)
                .await
                .map_err(|e| format!("write {}: {e}", out.display()))?;
            println!(
                "Delegated POP `{}` for VlanId {}",
                bundle.pop_id,
                root.vlan_id()
            );
            Ok(())
        }

        Command::EnrollPeer {
            root_key,
            vlan,
            label,
            ipv4,
            host_id,
            home_gateway,
            lan_cidrs,
            wireguard_pubkey_hex,
            ipsec_id,
            openvpn_cn,
            cert_sha256_hex,
            ttl_days,
            out,
            advd_url,
            provider_secret_hex,
        } => {
            let root = RootIdentity::from_secret_cbor(
                &tokio::fs::read(&root_key)
                    .await
                    .map_err(|e| format!("read {}: {e}", root_key.display()))?,
            )
            .map_err(|e| e.to_string())?;
            let vlan_desc = CloudVlanDescriptor::from_cbor(
                &tokio::fs::read(&vlan)
                    .await
                    .map_err(|e| format!("read {}: {e}", vlan.display()))?,
            )
            .map_err(|e| e.to_string())?;

            let cert_hash = cert_sha256_hex
                .as_deref()
                .map(decode_32_hex)
                .transpose()?;

            let peer_identity = match (wireguard_pubkey_hex, ipsec_id, openvpn_cn) {
                (Some(wg_hex), None, None) => VpnPeerIdentity::WireGuard {
                    public_key: decode_32_hex(&wg_hex)?,
                },
                (None, Some(id), None) => VpnPeerIdentity::IpsecIkev2 {
                    identity: id,
                    cert_sha256: cert_hash,
                },
                (None, None, Some(cn)) => VpnPeerIdentity::OpenVpn {
                    common_name: cn,
                    cert_sha256: cert_hash.ok_or_else(|| {
                        "--cert-sha256-hex is required for --openvpn-cn".to_string()
                    })?,
                },
                _ => {
                    return Err(
                        "specify exactly one of --wireguard-pubkey-hex, --ipsec-id, or --openvpn-cn"
                            .to_string(),
                    );
                }
            };

            let (role, assigned_ipv6) = if home_gateway {
                let parsed_lans = lan_cidrs
                    .iter()
                    .map(|s| s.parse::<IpCidr>())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                (
                    VlanMemberRole::HomeGateway {
                        lan_cidrs: parsed_lans,
                    },
                    root.ipv6_prefix().gateway_addr(),
                )
            } else {
                (
                    VlanMemberRole::Device,
                    root.ipv6_prefix()
                        .device_addr(host_id)
                        .map_err(|e| e.to_string())?,
                )
            };

            let cert = VlanMembershipCert::issue(
                &root,
                &vlan_desc,
                MembershipIssueParams {
                    member_label: label.clone(),
                    peer_identity,
                    role,
                    assigned_ipv4: ipv4,
                    assigned_ipv6,
                    capabilities: vec![CapabilityRule::AllowAll],
                    epoch: 1,
                    issued_at_unix: now,
                    expires_at_unix: now + ttl_days * 86_400,
                },
            )
            .map_err(|e| e.to_string())?;

            if let Some(out_path) = &out {
                tokio::fs::write(out_path, cert.to_cbor().map_err(|e| e.to_string())?)
                    .await
                    .map_err(|e| format!("write {}: {e}", out_path.display()))?;
            }
            if let Some(url) = &advd_url {
                let client = build_advd_client(url, provider_secret_hex.as_deref())?;
                client
                    .register_member(&cert)
                    .await
                    .map_err(|e| format!("register member on {url}: {e}"))?;
            }

            println!(
                "Enrolled `{label}` in {} -> IPv4 {ipv4}, IPv6 {assigned_ipv6}",
                vlan_desc.payload.domain
            );
            Ok(())
        }

        Command::AddServerIp {
            advd_url,
            provider_secret_hex,
            transport,
            ip,
            port,
            server_public_id,
            region,
        } => {
            let client = build_advd_client(&advd_url, provider_secret_hex.as_deref())?;
            let roster = client
                .add_provider_server(&AdvertisedVpnServer {
                    server_ip: ip,
                    port,
                    transport: transport.into(),
                    server_public_id,
                    region,
                })
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "Added {ip}:{port} ({:?}); provider now advertises {} server endpoint(s)",
                VpnTransport::from(transport),
                roster.len()
            );
            Ok(())
        }

        Command::ListServerIps { advd_url } => {
            let client = AdvdClient::new(&advd_url).map_err(|e| e.to_string())?;
            let servers = client
                .list_provider_servers()
                .await
                .map_err(|e| e.to_string())?;
            for s in servers {
                println!(
                    "{:?}\t{}:{}\tregion={:?}\tid={:?}",
                    s.transport, s.server_ip, s.port, s.region, s.server_public_id
                );
            }
            Ok(())
        }

        Command::SearchDomain {
            domain,
            advd_urls,
            expected_vlan_id,
        } => {
            let domain = H2cDomain::parse_normalized(&domain).map_err(|e| e.to_string())?;
            let pinned: Option<VlanId> = expected_vlan_id
                .map(|s| s.parse())
                .transpose()
                .map_err(|e: h2c_core::H2cError| e.to_string())?;
            let searcher = MultiProviderSearchClient::new(advd_urls).map_err(|e| e.to_string())?;
            let res = searcher
                .search_domain(&domain, pinned.as_ref())
                .await
                .map_err(|e| e.to_string())?;

            println!("Domain:    {}", res.domain);
            println!("VlanId:    {}", res.vlan_id);
            println!("Providers: {}", res.responding_providers.join(", "));
            println!("Verified VPN Server Endpoints ({}):", res.hits.len());
            for hit in &res.hits {
                println!(
                    "  - [{}] pop={:?} {:?} {}:{} prefixes={:?}",
                    hit.provider_id,
                    hit.pop_id,
                    hit.server.transport,
                    hit.server.server_ip,
                    hit.server.port,
                    hit.advertised_prefixes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                );
            }
            Ok(())
        }

        Command::RegisterRootDomain {
            domain,
            root_key,
            root_advd_url,
            delegate_ns,
            sequence,
            ttl_days,
            registrar_secret_hex,
            registrar_id,
        } => {
            let domain = H2cDomain::parse_normalized(&domain).map_err(|e| e.to_string())?;
            let root_bytes = tokio::fs::read(&root_key)
                .await
                .map_err(|e| format!("read {}: {e}", root_key.display()))?;
            let root = RootIdentity::from_secret_cbor(&root_bytes).map_err(|e| e.to_string())?;

            let mut ns_list = Vec::new();
            for spec in &delegate_ns {
                let (host, addr_str) = spec.split_once('=').ok_or_else(|| {
                    format!("expected `<ns_hostname>=<ip:port>`, got `{spec}`")
                })?;
                let sock: SocketAddr = addr_str
                    .parse()
                    .map_err(|e| format!("invalid glue socket `{addr_str}`: {e}"))?;
                ns_list.push(DelegatedProviderNs {
                    ns_hostname: host.trim().to_string(),
                    glue_endpoints: vec![sock],
                });
            }

            let claim = if registrar_secret_hex.is_some() {
                RootZoneClaim::sign_claim_with_registrar(
                    &root,
                    domain.clone(),
                    Some(registrar_id.clone()),
                    ns_list,
                    sequence,
                    now,
                    now + ttl_days * 86_400,
                )
            } else {
                RootZoneClaim::sign_claim(
                    &root,
                    domain.clone(),
                    ns_list,
                    sequence,
                    now,
                    now + ttl_days * 86_400,
                )
            }
            .map_err(|e| e.to_string())?;

            let client = AdvdClient::new(&root_advd_url).map_err(|e| e.to_string())?;
            let entry = if let Some(secret_hex) = &registrar_secret_hex {
                let secret = decode_32_hex(secret_hex)?;
                client
                    .submit_registry_domain_claim(&claim, &secret, &registrar_id)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                client
                    .submit_root_zone_claim(&claim)
                    .await
                    .map_err(|e| e.to_string())?
            };
            println!(
                "Committed blinded commitment {} for {domain} to H2C Root Zone log index #{} (entry_hash={})",
                entry.claim.payload.domain_commitment,
                entry.index,
                hex::encode(entry.entry_hash)
            );
            Ok(())
        }

        Command::DomainCommitment { domain } => {
            let domain = H2cDomain::parse_normalized(&domain).map_err(|e| e.to_string())?;
            let commitment = DomainCommitment::from_domain(&domain);
            println!("Domain:     {domain} (local only, never transmitted)");
            println!("Commitment: {commitment}");
            Ok(())
        }

        Command::ResolveDns { domain, root_dns } => {
            let domain = H2cDomain::parse_normalized(&domain).map_err(|e| e.to_string())?;
            let resolver = H2cDnsResolver::new(root_dns).map_err(|e| e.to_string())?;
            let resolved = resolver
                .resolve_domain(&domain)
                .await
                .map_err(|e| e.to_string())?;

            println!("Domain:      {}", resolved.domain);
            println!("VlanId:      {}", resolved.vlan_id);
            println!("DelegatedNS: {}", resolved.delegated_nameservers.join(", "));
            println!("IPv4 A:      {:?}", resolved.ipv4_servers);
            println!("IPv6 AAAA:   {:?}", resolved.ipv6_servers);
            for ep in &resolved.service_endpoints {
                println!("SVCB:        {:?} {}:{}", ep.transport, ep.server_ip, ep.port);
            }
            Ok(())
        }

        Command::GenerateMnemonicKey { out } => {
            let (root, mnemonic) =
                RootIdentity::generate_with_mnemonic().map_err(|e| e.to_string())?;
            let bytes = root.to_secret_cbor().map_err(|e| e.to_string())?;
            tokio::fs::write(&out, bytes)
                .await
                .map_err(|e| format!("write {}: {e}", out.display()))?;
            println!("Saved RootIdentity -> {}", out.display());
            println!("VlanId:            {}", root.vlan_id());
            println!("24-Word Recovery:  {}", mnemonic.phrase());
            Ok(())
        }

        Command::RecoverMnemonicKey { phrase, out } => {
            let root = RootIdentity::from_mnemonic_phrase(&phrase).map_err(|e| e.to_string())?;
            let bytes = root.to_secret_cbor().map_err(|e| e.to_string())?;
            tokio::fs::write(&out, bytes)
                .await
                .map_err(|e| format!("write {}: {e}", out.display()))?;
            println!("Recovered RootIdentity -> {}", out.display());
            println!("VlanId:                {}", root.vlan_id());
            Ok(())
        }

        Command::SplitShamir {
            root_key,
            threshold,
            total,
            label,
        } => {
            let raw = tokio::fs::read(&root_key)
                .await
                .map_err(|e| format!("read {}: {e}", root_key.display()))?;
            let root = RootIdentity::from_secret_cbor(&raw).map_err(|e| e.to_string())?;
            let shares = root
                .split_shamir(threshold, total, label)
                .map_err(|e| e.to_string())?;
            println!(
                "Split RootIdentity (VlanId={}) into {threshold}-of-{total} Shamir shares:",
                root.vlan_id()
            );
            for s in &shares {
                let compact = s.encode_compact().map_err(|e| e.to_string())?;
                println!("Share #{}: {compact}", s.share_index);
            }
            Ok(())
        }

        Command::RecoverShamir { shares, out } => {
            let mut parsed = Vec::with_capacity(shares.len());
            for raw in &shares {
                parsed.push(ShamirRecoveryShare::decode_compact(raw).map_err(|e| e.to_string())?);
            }
            let root = RootIdentity::recover_from_shamir(&parsed).map_err(|e| e.to_string())?;
            let bytes = root.to_secret_cbor().map_err(|e| e.to_string())?;
            tokio::fs::write(&out, bytes)
                .await
                .map_err(|e| format!("write {}: {e}", out.display()))?;
            println!("Recovered RootIdentity -> {}", out.display());
            println!("VlanId:                {}", root.vlan_id());
            Ok(())
        }
    }
}

fn build_advd_client(url: &str, secret_hex: Option<&str>) -> Result<AdvdClient, String> {
    let client = AdvdClient::new(url).map_err(|e| e.to_string())?;
    if let Some(hex_str) = secret_hex {
        let secret = decode_32_hex(hex_str)?;
        Ok(client.with_provider_secret(secret, "h2c-admin"))
    } else {
        Ok(client)
    }
}

fn decode_32_hex(raw: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex `{raw}`: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("expected 32 bytes (64 hex chars), got `{raw}`"))
}
