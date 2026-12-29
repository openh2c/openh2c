//! # `h2c-advd` — H2C Cloud VLAN Route Advertisement, Server-IP Roster & Multi-Provider Search
//!
//! Implements the server-side BGP/DNS-like Cloud VLAN directory for **H2C VPN Server Plugins**
//! and **Commercial Application Multi-Provider Discovery**:
//! - **Provider VPN Server IP Advertisement List:** Allows VPN providers to advertise their public
//!   WireGuard, IPsec, and OpenVPN server IPv4/IPv6 addresses (`/v1/provider/servers`) alongside
//!   POP-signed `SignedRouteAnnouncement` server endpoints.
//! - **Cross-Provider Commercial App Search ([`client::MultiProviderSearchClient`]):** Searches
//!   `/v1/search/domain/{domain}` across multiple independent VPN providers in parallel, verifying
//!   all `Ed448 + SLH-DSA-SHAKE-256f` and `Ed448 + ML-DSA-87` signatures and rejecting spoofing.
//! - **Account Cloud VLAN & Stock Peer Directory ([`store::RouteStore`]):** Stores root-signed
//!   [`h2c_core::CloudVlanDescriptor`] and [`h2c_core::VlanMembershipCert`] records for $O(1)$
//!   WireGuard, IPsec, and OpenVPN server plugin peer authentication.
//! - **Inter-Provider BGP-Like Federation ([`server`]):** Propagates Cloud VLANs and POP routes across
//!   peering `h2c-advd` servers with `AS_PATH` loop detection.

#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod dns;
pub mod error;
pub mod server;
pub mod store;
pub mod types;

pub use auth::{PROVIDER_TOKEN_HEADER, ProviderAuthPolicy, ProviderAuthToken};
pub use client::{AdvdClient, MultiProviderSearchClient};
pub use dns::{
    DNS_QTYPE_ANY, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_NS, DNS_TYPE_SVCB, DNS_TYPE_TXT, DnsMessage,
    DnsQuestion, DnsRdata, DnsRecord, DnsResolvedDomain, H2cDnsResolver,
    answer_root_zone_dns_query, spawn_dns_server,
};
pub use error::{AdvdError, ApiErrorBody, Result};
pub use server::{AdvdNode, build_router, spawn_server};
pub use store::{RouteStore, StoreConfig, StoreStats, unix_now};
pub use types::{
    AdvdStatus, AuthenticatedPeerContext, CloudVlanRib, DomainSearchResponse, FederatedEntry,
    FederatedPopRoute, FederationAnnouncement, IngestOutcome, MultiProviderDomainSearchResult,
    PeerRegistration, PublishAck, VerifiedProviderServerHit,
};

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, SocketAddr},
        sync::Arc,
    };

    use h2c_core::{
        AdvertisedVpnServer, CapabilityRule, CloudVlanDescriptor, CloudVlanParams, H2cDomain,
        IpCidr, MembershipIssueParams, PopOperationalIdentity, PublishRouteParams, RootIdentity,
        SignedRouteAnnouncement, VlanMemberRole, VlanMembershipCert, VpnPeerIdentity, VpnTransport,
    };

    use super::*;

    #[tokio::test]
    async fn commercial_app_searches_server_ips_across_multiple_vpn_providers_and_rejects_spoof() {
        let now = unix_now();
        let domain = H2cDomain::new("#my-home").unwrap();
        let home_lan: IpCidr = "192.168.1.0/24".parse().unwrap();

        // Legitimate #my-home account root key shared across two authorized VPN providers (multi-homed!)
        let root = RootIdentity::generate().unwrap();
        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: None,
                routed_home_cidrs: vec![home_lan],
                dns_servers: vec![],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();

        // Spin up 3 independent VPN providers' advertisement servers:
        //  - Provider Alpha (authorized for #my-home: advertises 198.51.100.10 WG + 198.51.100.11 IPsec)
        //  - Provider Beta  (authorized for #my-home: advertises 203.0.113.50 OpenVPN + 2001:db8:be7a::1 WG)
        //  - Provider Rogue (unauthorized imposter advertising 192.0.2.66 with a forged RootIdentity for #my-home!)
        let (addr_alpha, _t1) = spawn_server(
            AdvdNode::new(
                RouteStore::open(
                    StoreConfig {
                        provider_id: "vpn-provider-alpha".to_string(),
                        ..StoreConfig::default()
                    },
                    Vec::new(),
                )
                .await
                .unwrap(),
                ProviderAuthPolicy::Open,
            )
            .unwrap(),
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        )
        .await
        .unwrap();
        let url_alpha = format!("http://{addr_alpha}");

        let (addr_beta, _t2) = spawn_server(
            AdvdNode::new(
                RouteStore::open(
                    StoreConfig {
                        provider_id: "vpn-provider-beta".to_string(),
                        ..StoreConfig::default()
                    },
                    Vec::new(),
                )
                .await
                .unwrap(),
                ProviderAuthPolicy::Open,
            )
            .unwrap(),
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        )
        .await
        .unwrap();
        let url_beta = format!("http://{addr_beta}");

        let (addr_rogue, _t3) = spawn_server(
            AdvdNode::new(
                RouteStore::open(
                    StoreConfig {
                        provider_id: "vpn-provider-rogue".to_string(),
                        ..StoreConfig::default()
                    },
                    Vec::new(),
                )
                .await
                .unwrap(),
                ProviderAuthPolicy::Open,
            )
            .unwrap(),
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        )
        .await
        .unwrap();
        let url_rogue = format!("http://{addr_rogue}");

        // Configure Provider Alpha's server IP advertisement list & POP route
        let alpha_admin = AdvdClient::new(&url_alpha).unwrap();
        alpha_admin
            .add_provider_server(&AdvertisedVpnServer {
                server_ip: "198.51.100.10".parse().unwrap(),
                port: 51820,
                transport: VpnTransport::WireGuard,
                server_public_id: Some("alpha-anycast-wg-pk".to_string()),
                region: Some("us-east".to_string()),
            })
            .await
            .unwrap();
        alpha_admin.register_vlan(&vlan).await.unwrap();

        let pop_alpha = PopOperationalIdentity::generate("alpha.pop-nyc1").unwrap();
        let del_alpha = root.delegate_pop(&pop_alpha, 1, now - 10, now + 3600).unwrap();
        let sra_alpha = SignedRouteAnnouncement::publish(
            &pop_alpha,
            PublishRouteParams {
                provider_id: "vpn-provider-alpha".to_string(),
                domain: domain.clone(),
                delegation: del_alpha,
                vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "198.51.100.11".parse().unwrap(),
                    port: 4500,
                    transport: VpnTransport::IpsecIkev2,
                    server_public_id: Some("nyc1.alpha.vpn".to_string()),
                    region: Some("us-east".to_string()),
                }],
                advertised_prefixes: vec![home_lan],
                trunk_addr: "198.51.100.11:51880".to_string(),
                active_transports: vec![VpnTransport::IpsecIkev2],
                sequence: 1,
                issued_at_unix: now - 5,
                expires_at_unix: now + 1800,
            },
        )
        .unwrap();
        alpha_admin.publish_pop_sra(&sra_alpha).await.unwrap();

        // Configure Provider Beta's server IP advertisement list & POP route for the SAME #my-home!
        let beta_admin = AdvdClient::new(&url_beta).unwrap();
        beta_admin
            .add_provider_server(&AdvertisedVpnServer {
                server_ip: "203.0.113.50".parse().unwrap(),
                port: 1194,
                transport: VpnTransport::OpenVpn,
                server_public_id: Some("ovpn.beta.vpn".to_string()),
                region: Some("eu-central".to_string()),
            })
            .await
            .unwrap();
        beta_admin.register_vlan(&vlan).await.unwrap();

        let pop_beta = PopOperationalIdentity::generate("beta.pop-fra1").unwrap();
        let del_beta = root.delegate_pop(&pop_beta, 1, now - 10, now + 3600).unwrap();
        let sra_beta = SignedRouteAnnouncement::publish(
            &pop_beta,
            PublishRouteParams {
                provider_id: "vpn-provider-beta".to_string(),
                domain: domain.clone(),
                delegation: del_beta,
                vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "2001:db8:be7a::1".parse().unwrap(),
                    port: 51820,
                    transport: VpnTransport::WireGuard,
                    server_public_id: Some("fra1-wg-pk".to_string()),
                    region: Some("eu-central".to_string()),
                }],
                advertised_prefixes: vec![home_lan],
                trunk_addr: "[2001:db8:be7a::1]:51880".to_string(),
                active_transports: vec![VpnTransport::WireGuard],
                sequence: 1,
                issued_at_unix: now - 5,
                expires_at_unix: now + 1800,
            },
        )
        .unwrap();
        beta_admin.publish_pop_sra(&sra_beta).await.unwrap();

        // Rogue Provider sets up a fake #my-home with a DIFFERENT RootIdentity!
        let rogue_root = RootIdentity::generate().unwrap();
        let rogue_vlan = CloudVlanDescriptor::issue(
            &rogue_root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: None,
                routed_home_cidrs: vec![],
                dns_servers: vec![],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        let rogue_admin = AdvdClient::new(&url_rogue).unwrap();
        rogue_admin
            .add_provider_server(&AdvertisedVpnServer {
                server_ip: "192.0.2.66".parse().unwrap(),
                port: 51820,
                transport: VpnTransport::WireGuard,
                server_public_id: None,
                region: None,
            })
            .await
            .unwrap();
        rogue_admin.register_vlan(&rogue_vlan).await.unwrap();

        // Commercial Application searches across ALL THREE VPN providers simultaneously!
        let search_client =
            MultiProviderSearchClient::new(vec![url_alpha, url_beta, url_rogue]).unwrap();
        let search_res = search_client
            .search_domain(&domain, Some(root.vlan_id()))
            .await
            .unwrap();

        assert_eq!(&search_res.vlan_id, root.vlan_id());
        assert_eq!(
            search_res.responding_providers,
            vec![
                "vpn-provider-alpha".to_string(),
                "vpn-provider-beta".to_string()
            ]
        );

        let expected_ips: Vec<IpAddr> = vec![
            "198.51.100.10".parse().unwrap(),
            "198.51.100.11".parse().unwrap(),
            "203.0.113.50".parse().unwrap(),
            "2001:db8:be7a::1".parse().unwrap(),
        ];
        for ip in &expected_ips {
            assert!(
                search_res.server_ips.contains(ip),
                "missing expected advertised VPN server IP {ip}"
            );
        }
        assert!(
            !search_res
                .server_ips
                .contains(&"192.0.2.66".parse::<IpAddr>().unwrap()),
            "rogue provider IP must be cryptographically rejected"
        );
    }

    #[tokio::test]
    async fn multi_provider_federation_and_provider_control_token_auth() {
        let now = unix_now();
        let provider_secret = [0x42u8; 32];

        let store_a = RouteStore::open(
            StoreConfig {
                provider_id: "as64510.provider-a".to_string(),
                ..StoreConfig::default()
            },
            Vec::new(),
        )
        .await
        .unwrap();
        let node_a = AdvdNode::new(
            store_a,
            ProviderAuthPolicy::RequireToken {
                shared_secret: provider_secret,
            },
        )
        .unwrap();
        let (addr_a, _srv_a) = spawn_server(Arc::clone(&node_a), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let url_a = format!("http://{addr_a}");

        let store_b = RouteStore::open(
            StoreConfig {
                provider_id: "as64520.provider-b".to_string(),
                ..StoreConfig::default()
            },
            vec![url_a.clone()],
        )
        .await
        .unwrap();
        let node_b = AdvdNode::new(
            store_b,
            ProviderAuthPolicy::RequireToken {
                shared_secret: provider_secret,
            },
        )
        .unwrap();
        let (addr_b, _srv_b) = spawn_server(Arc::clone(&node_b), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let url_b = format!("http://{addr_b}");

        let unauth_client_a = AdvdClient::new(&url_a).unwrap();
        let client_a = AdvdClient::new(&url_a)
            .unwrap()
            .with_provider_secret(provider_secret, "h2c-admin");
        let client_b = AdvdClient::new(&url_b)
            .unwrap()
            .with_provider_secret(provider_secret, "pop-b");

        client_a.register_peer(&url_b).await.unwrap();

        let domain = H2cDomain::new("#smith-home").unwrap();
        let root = RootIdentity::generate().unwrap();
        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: None,
                routed_home_cidrs: vec![],
                dns_servers: vec![],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();

        assert!(matches!(
            unauth_client_a.register_vlan(&vlan).await,
            Err(AdvdError::Unauthorized(_))
        ));

        client_a.register_vlan(&vlan).await.unwrap();

        let wg_phone_id = VpnPeerIdentity::WireGuard {
            public_key: [0x55; 32],
        };
        let phone_cert = VlanMembershipCert::issue(
            &root,
            &vlan,
            MembershipIssueParams {
                member_label: "smith-phone".to_string(),
                peer_identity: wg_phone_id.clone(),
                role: VlanMemberRole::Device,
                assigned_ipv4: vlan.payload.ipv4_cidr.host_addr(5).unwrap(),
                assigned_ipv6: root.ipv6_prefix().device_addr(5).unwrap(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        client_a.register_member(&phone_cert).await.unwrap();

        let pop = PopOperationalIdentity::generate("as64510.wg-pop1").unwrap();
        let delegation = root.delegate_pop(&pop, 1, now - 10, now + 3600).unwrap();
        let sra = SignedRouteAnnouncement::publish(
            &pop,
            PublishRouteParams {
                provider_id: "as64510.provider-a".to_string(),
                domain: domain.clone(),
                delegation,
                vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "198.51.100.44".parse().unwrap(),
                    port: 51820,
                    transport: VpnTransport::WireGuard,
                    server_public_id: None,
                    region: None,
                }],
                advertised_prefixes: phone_cert.advertised_member_prefixes(),
                trunk_addr: "198.51.100.44:51880".to_string(),
                active_transports: vec![VpnTransport::WireGuard],
                sequence: 5,
                issued_at_unix: now - 5,
                expires_at_unix: now + 1800,
            },
        )
        .unwrap();
        client_a.publish_pop_sra(&sra).await.unwrap();

        // POP on Provider B resolves `#smith-home` across federated `h2c-advd` peering!
        let rib = client_b.resolve_rib_by_domain(&domain).await.unwrap();
        assert_eq!(rib.pop_routes.len(), 1);
        assert_eq!(rib.pop_routes[0].sra.payload.sequence, 5);
        assert_eq!(
            rib.pop_routes[0].as_path,
            vec![
                "as64510.provider-a".to_string(),
                "as64520.provider-b".to_string()
            ]
        );
    }
}
