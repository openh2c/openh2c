//! # `h2c-vpn-server` — Open-Source Multi-VPN Server Plugin Suite for H2C Cloud VLANs
//!
//! Server-only plugin engine allowing **100% unmodified** WireGuard, IPsec (IKEv2 / strongSwan),
//! and OpenVPN clients to connect to any participating VPN POP and automatically join their
//! `#domain` Cloud VLAN (e.g. `#my-home`):
//! - [`engine::CloudVlanPopEngine`]: Per-POP Cloud VLAN virtual router, L3/L4 capability firewall,
//!   live `h2c-advd` BGP/DNS route & server-IP publisher, and UDP POP-to-POP hybrid-PQ
//!   (`X448 + ML-KEM-1024`) trunk switch.
//! - [`vici`]: Authentic strongSwan binary VICI protocol codec & `/var/run/charon.vici` event bridge.
//! - [`ipc`]: Local POP Unix-socket control protocol (`/run/h2c/popd.sock`) serving C FFI plugins.
//! - [`plugins`]: `WireGuardServerPlugin`, `IpsecStrongSwanPlugin`, and `OpenVpnServerPlugin`.

#![forbid(unsafe_code)]

pub mod bgp;
pub mod engine;
pub mod error;
pub mod ipc;
pub mod kernel_dataplane;
pub mod mx_relay;
pub mod packet;
pub mod plugins;
pub mod vici;

pub use bgp::{
    BGP_MARKER, BGP_VERSION_4, BgpMessage, BgpProxySpeaker, BgpSpeakerConfig, BgpUpdate,
    render_frrouting_bgp_config,
};
pub use engine::{CloudVlanPopEngine, ForwardOutcome, PeerSessionConfig, PopEngineConfig};
pub use error::{PluginError, Result};
pub use ipc::{PopIpcRequest, PopIpcResponse, spawn_pop_ipc_server, sync_ipc_call};
pub use kernel_dataplane::{
    KernelDataplaneSyncReport, attach_framed_l3_tunnel_stream, probe_linux_tun_node,
    render_pop_vlan_nftables, sync_peer_to_linux_kernel,
};
pub use mx_relay::{MxCloudVlanRoute, PopMxInboundRelay};
pub use packet::{ParsedIpHeader, build_ipv4_l4_packet, inspect_ip_packet};
pub use plugins::{
    IpsecChildSaConfig, IpsecStrongSwanPlugin, OpenVpnConnectConfig, OpenVpnServerPlugin,
    WireGuardServerDirective, WireGuardServerPlugin,
};
pub use vici::{ViciNode, ViciPacket, ViciSection};

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use h2c_advd::{
        AdvdClient, AdvdNode, H2cDnsResolver, MultiProviderSearchClient, ProviderAuthPolicy,
        RouteStore, StoreConfig, spawn_dns_server, spawn_server, unix_now,
    };
    use h2c_core::{
        AdvertisedVpnServer, CapabilityRule, CloudVlanDescriptor, CloudVlanParams,
        DelegatedProviderNs, H2cDomain, IpCidr, Ipv4Cidr, MembershipIssueParams,
        PopOperationalIdentity, RootIdentity, RootZoneClaim, TransportProto, VlanMemberRole,
        VlanMembershipCert, VpnPeerIdentity, VpnTransport,
    };
    use tokio::net::{TcpListener, UnixListener};

    use super::*;

    #[tokio::test]
    async fn global_h2c_root_dns_ns_delegation_and_live_bgp4_cloud_vlan_proxy_emission() {
        let now = unix_now();
        let domain = H2cDomain::new("#my-home").unwrap(); // Strictly `#my-home` (no .com!)
        let root = RootIdentity::generate().unwrap();

        // 1. Spin up:
        //    - Global H2C Root Zone HTTP + Native UDP/TCP DNS Server
        //    - VPN Provider Alpha HTTP + Authoritative UDP/TCP DNS Server
        //    - VPN Provider Beta  HTTP + Authoritative UDP/TCP DNS Server
        let root_node = AdvdNode::new(
            RouteStore::open(
                StoreConfig {
                    provider_id: "h2c-root-zone".to_string(),
                    ..StoreConfig::default()
                },
                Vec::new(),
            )
            .await
            .unwrap(),
            ProviderAuthPolicy::Open,
        )
        .unwrap();
        let (root_http_addr, _rh) =
            spawn_server(Arc::clone(&root_node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (root_dns_addr, _rd_u, _rd_t) =
            spawn_dns_server(root_node, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();

        let alpha_node = AdvdNode::new(
            RouteStore::open(
                StoreConfig {
                    provider_id: "provider-alpha".to_string(),
                    ..StoreConfig::default()
                },
                Vec::new(),
            )
            .await
            .unwrap(),
            ProviderAuthPolicy::Open,
        )
        .unwrap();
        let (alpha_http_addr, _ah) =
            spawn_server(Arc::clone(&alpha_node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (alpha_dns_addr, _ad_u, _ad_t) =
            spawn_dns_server(alpha_node, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();

        let beta_node = AdvdNode::new(
            RouteStore::open(
                StoreConfig {
                    provider_id: "provider-beta".to_string(),
                    ..StoreConfig::default()
                },
                Vec::new(),
            )
            .await
            .unwrap(),
            ProviderAuthPolicy::Open,
        )
        .unwrap();
        let (beta_http_addr, _bh) =
            spawn_server(Arc::clone(&beta_node), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (beta_dns_addr, _bd_u, _bd_t) =
            spawn_dns_server(beta_node, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();

        // 2. Globally register `#my-home` in the H2C Root Zone Transparency Log with NS delegations
        //    to BOTH Provider Alpha and Provider Beta!
        let root_claim = RootZoneClaim::sign_claim(
            &root,
            domain.clone(),
            vec![
                DelegatedProviderNs {
                    ns_hostname: "ns1.provider-alpha".to_string(),
                    glue_endpoints: vec![alpha_dns_addr],
                },
                DelegatedProviderNs {
                    ns_hostname: "ns1.provider-beta".to_string(),
                    glue_endpoints: vec![beta_dns_addr],
                },
            ],
            1,
            now - 10,
            now + 86_400,
        )
        .unwrap();
        let root_client = AdvdClient::new(&format!("http://{root_http_addr}")).unwrap();
        root_client.submit_root_zone_claim(&root_claim).await.unwrap();

        // Audit the H2C Root Zone transparency log & verify strict zero-knowledge home domain privacy!
        let verified_log = root_client.fetch_verified_root_zone_log().await.unwrap();
        assert_eq!(verified_log.len(), 1);
        let log_json = serde_json::to_string(&verified_log).unwrap();
        assert!(
            !log_json.contains("my-home"),
            "public Root Zone transparency log must never expose cleartext home #domain names"
        );
        assert!(
            !log_json.contains("ns1.provider-alpha"),
            "public Root Zone transparency log must encrypt delegated NS records"
        );

        // 3. Provision `#my-home` Cloud VLAN on Provider Alpha & Provider Beta
        let home_lan: IpCidr = "192.168.10.0/24".parse().unwrap();
        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: Some("10.210.1.0/24".parse().unwrap()),
                routed_home_cidrs: vec![home_lan],
                dns_servers: vec![],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 86_400,
            },
        )
        .unwrap();

        let alpha_url = format!("http://{alpha_http_addr}");
        let beta_url = format!("http://{beta_http_addr}");
        let alpha_client = AdvdClient::new(&alpha_url).unwrap();
        let beta_client = AdvdClient::new(&beta_url).unwrap();
        alpha_client.register_vlan(&vlan).await.unwrap();
        beta_client.register_vlan(&vlan).await.unwrap();
        beta_client
            .add_provider_server(&AdvertisedVpnServer {
                server_ip: "203.0.113.77".parse().unwrap(),
                port: 1194,
                transport: VpnTransport::OpenVpn,
                server_public_id: None,
                region: Some("eu-fra".to_string()),
            })
            .await
            .unwrap();

        let home_gw_cert = VlanMembershipCert::issue(
            &root,
            &vlan,
            MembershipIssueParams {
                member_label: "home-ipsec-gw".to_string(),
                peer_identity: VpnPeerIdentity::IpsecIkev2 {
                    identity: "gw@my-home".to_string(),
                    cert_sha256: None,
                },
                role: VlanMemberRole::HomeGateway {
                    lan_cidrs: vec![home_lan],
                },
                assigned_ipv4: Ipv4Addr::new(10, 210, 1, 1),
                assigned_ipv6: root.ipv6_prefix().gateway_addr(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 86_400,
            },
        )
        .unwrap();
        alpha_client.register_member(&home_gw_cert).await.unwrap();

        // 4. Start a mock Upstream ISP BGP-4 Router (`AS64500`) over TCP and peer Provider Alpha's POP (`AS4200000001`)!
        let isp_bgp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let isp_bgp_addr = isp_bgp_listener.local_addr().unwrap();
        let (bgp_updates_tx, mut bgp_updates_rx) = tokio::sync::mpsc::unbounded_channel();

        tokio::spawn(async move {
            let (mut sock, _) = isp_bgp_listener.accept().await.unwrap();
            let peer_open = BgpMessage::read_from(&mut sock).await.unwrap();
            assert!(matches!(
                peer_open,
                BgpMessage::Open {
                    my_asn: 4_200_000_001,
                    ..
                }
            ));
            BgpMessage::Open {
                version: BGP_VERSION_4,
                my_asn: 64500,
                hold_time: 90,
                router_id: Ipv4Addr::new(192, 0, 2, 1),
            }
            .write_to(&mut sock)
            .await
            .unwrap();

            let ka = BgpMessage::read_from(&mut sock).await.unwrap();
            assert_eq!(ka, BgpMessage::Keepalive);
            BgpMessage::Keepalive.write_to(&mut sock).await.unwrap();

            while let Ok(msg) = BgpMessage::read_from(&mut sock).await {
                if let BgpMessage::Update(u) = msg {
                    let _ = bgp_updates_tx.send(u);
                }
            }
        });

        let pop_alpha = PopOperationalIdentity::generate("alpha.pop-chi1").unwrap();
        let del_alpha = root
            .delegate_pop(&pop_alpha, 1, now - 10, now + 86_400)
            .unwrap();
        let (alpha_engine, _trunk_h) = CloudVlanPopEngine::start(
            pop_alpha,
            alpha_client,
            PopEngineConfig {
                provider_id: "provider-alpha".to_string(),
                trunk_bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertised_vpn_servers: vec![
                    AdvertisedVpnServer {
                        server_ip: "198.51.100.10".parse().unwrap(),
                        port: 4500,
                        transport: VpnTransport::IpsecIkev2,
                        server_public_id: None,
                        region: Some("us-ord".to_string()),
                    },
                    AdvertisedVpnServer {
                        server_ip: "2001:db8:4200::10".parse().unwrap(),
                        port: 51820,
                        transport: VpnTransport::WireGuard,
                        server_public_id: None,
                        region: Some("us-ord".to_string()),
                    },
                ],
            },
        )
        .await
        .unwrap();
        alpha_engine.install_pop_delegation(del_alpha).await.unwrap();

        let (bgp_speaker, _bgp_h) = BgpProxySpeaker::connect(BgpSpeakerConfig {
            local_asn: 4_200_000_001,
            router_id: Ipv4Addr::new(198, 51, 100, 10),
            peer_addr: isp_bgp_addr,
            ipv4_next_hop: Ipv4Addr::new(198, 51, 100, 10),
            ipv6_next_hop: Some("2001:db8:4200::10".parse().unwrap()),
            hold_time_secs: 90,
            local_pref: Some(200),
            proxy_prefixes: vec![
                "198.51.100.0/24".parse().unwrap(),
                "2001:db8:4200::/48".parse().unwrap(),
            ],
        })
        .await
        .unwrap();
        alpha_engine.attach_bgp_speaker(bgp_speaker).await;

        // 5. `#my-home`'s stock IPsec router connects -> POP emits real BGP-4 UPDATE for Cloud VLAN proxy prefixes!
        let alpha_ipsec = IpsecStrongSwanPlugin::new(alpha_engine);
        let (_sa_cfg, _gw_rx) = alpha_ipsec.on_ike_auth("gw@my-home", None).await.unwrap();

        let announced = tokio::time::timeout(Duration::from_secs(3), bgp_updates_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(announced.origin_as, 4_200_000_001);
        assert_eq!(
            announced.announced_ipv4,
            vec!["198.51.100.0/24".parse().unwrap()]
        );
        assert_eq!(
            announced.announced_ipv6,
            vec![
                "2001:db8:4200::/48"
                    .parse::<IpCidr>()
                    .map(|c| match c {
                        IpCidr::V6(v6) => v6,
                        IpCidr::V4(_) => unreachable!(),
                    })
                    .unwrap()
            ]
        );

        // 6. Commercial application inputs JUST `#my-home` into the pure-DNS iterative resolver!
        let dns_resolver = H2cDnsResolver::new(vec![root_dns_addr]).unwrap();
        let resolved = dns_resolver.resolve_domain(&domain).await.unwrap();

        assert_eq!(&resolved.vlan_id, root.vlan_id());
        assert_eq!(&resolved.root_public_key, root.public_key());
        assert_eq!(
            resolved.delegated_nameservers,
            vec![
                "ns1.provider-alpha".to_string(),
                "ns1.provider-beta".to_string()
            ]
        );
        // Discovered BGP-emitted Cloud VLAN Server/Proxy IPs across BOTH Provider Alpha and Provider Beta!
        assert!(resolved.ipv4_servers.contains(&"198.51.100.10".parse().unwrap()));
        assert!(resolved.ipv4_servers.contains(&"203.0.113.77".parse().unwrap()));
        assert!(resolved.ipv6_servers.contains(&"2001:db8:4200::10".parse().unwrap()));
        assert_eq!(resolved.service_endpoints.len(), 3);

        // 7. Home router disconnects -> POP emits real BGP-4 Withdrawal UPDATE!
        alpha_ipsec.on_ike_down("gw@my-home", None).await.unwrap();
        let withdrawn = tokio::time::timeout(Duration::from_secs(3), bgp_updates_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            withdrawn.withdrawn_ipv4,
            vec!["198.51.100.0/24".parse().unwrap()]
        );
        assert_eq!(withdrawn.withdrawn_ipv6.len(), 1);
    }

    #[tokio::test]
    async fn strongswan_vici_binary_wire_codec_and_live_event_bridge() {
        let now = unix_now();
        let store = RouteStore::open(StoreConfig::default(), Vec::new())
            .await
            .unwrap();
        let (advd_addr, _advd_srv) =
            spawn_server(AdvdNode::new(store, ProviderAuthPolicy::Open).unwrap(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let advd_url = format!("http://{advd_addr}");
        let admin = AdvdClient::new(&advd_url).unwrap();

        let root = RootIdentity::generate().unwrap();
        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: H2cDomain::new("#vici-home").unwrap(),
                ipv4_cidr: Some("10.180.1.0/24".parse().unwrap()),
                routed_home_cidrs: vec![],
                dns_servers: vec!["10.180.1.1".parse().unwrap()],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        admin.register_vlan(&vlan).await.unwrap();

        let ike_peer = VlanMembershipCert::issue(
            &root,
            &vlan,
            MembershipIssueParams {
                member_label: "ios-ikev2".to_string(),
                peer_identity: VpnPeerIdentity::IpsecIkev2 {
                    identity: "ios@vici-home.vpn".to_string(),
                    cert_sha256: None,
                },
                role: VlanMemberRole::Device,
                assigned_ipv4: Ipv4Addr::new(10, 180, 1, 25),
                assigned_ipv6: root.ipv6_prefix().device_addr(25).unwrap(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        admin.register_member(&ike_peer).await.unwrap();

        let pop = PopOperationalIdentity::generate("as64512.pop-vici").unwrap();
        let del = root.delegate_pop(&pop, 1, now - 10, now + 3600).unwrap();
        let (engine, _trunk) = CloudVlanPopEngine::start(
            pop,
            AdvdClient::new(&advd_url).unwrap(),
            PopEngineConfig {
                provider_id: "as64512".to_string(),
                trunk_bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertised_vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "198.51.100.200".parse().unwrap(),
                    port: 4500,
                    transport: VpnTransport::IpsecIkev2,
                    server_public_id: None,
                    region: None,
                }],
            },
        )
        .await
        .unwrap();
        engine.install_pop_delegation(del).await.unwrap();

        // Simulate strongSwan `charon.vici` Unix socket
        let sock_path = std::env::temp_dir().join(format!(
            "mock-charon-{}.vici",
            hex::encode(h2c_core::crypto::hash::random_array::<6>().unwrap())
        ));
        let mock_charon = UnixListener::bind(&sock_path).unwrap();

        let plugin = Arc::new(IpsecStrongSwanPlugin::new(Arc::clone(&engine)));
        let bridge_path = sock_path.clone();
        let _bridge_task = tokio::spawn(async move {
            let _ = vici::run_strongswan_vici_bridge(&bridge_path, plugin).await;
        });

        let (mut charon_conn, _) = mock_charon.accept().await.unwrap();
        // 1. Expect EVENT_REGISTER("ike-updown") from h2c-popd
        let reg_pkt = vici::read_vici_packet(&mut charon_conn).await.unwrap();
        assert_eq!(
            reg_pkt,
            ViciPacket::EventRegister {
                name: "ike-updown".to_string()
            }
        );
        vici::write_vici_packet(&mut charon_conn, &ViciPacket::EventConfirm)
            .await
            .unwrap();

        // 2. Emit binary EVENT("ike-updown") with remote-id = "ios@vici-home.vpn"
        let mut sa_sec = ViciSection::default();
        sa_sec.insert_str("remote-id", "ios@vici-home.vpn");
        let mut ev_payload = ViciSection::default();
        ev_payload.insert_str("up", "yes");
        ev_payload.insert_section("ike-conn-1", sa_sec);

        vici::write_vici_packet(
            &mut charon_conn,
            &ViciPacket::Event {
                name: "ike-updown".to_string(),
                payload: ev_payload,
            },
        )
        .await
        .unwrap();

        // 3. Receive VICI `load-pool` command assigning 10.180.1.25/32!
        let cmd_pkt = tokio::time::timeout(
            Duration::from_secs(3),
            vici::read_vici_packet(&mut charon_conn),
        )
        .await
        .unwrap()
        .unwrap();
        match cmd_pkt {
            ViciPacket::CmdRequest { name, payload } => {
                assert_eq!(name, "load-pool");
                let pool = payload.get_section("h2c-ios-ikev2").unwrap();
                assert_eq!(pool.get_str("addrs"), Some("10.180.1.25/32"));
            }
            other => panic!("expected load-pool CmdRequest, got {other:?}"),
        }

        let _ = std::fs::remove_file(&sock_path);
    }

    #[tokio::test]
    async fn cross_protocol_three_pop_cloud_vlan_switching_and_server_ip_search() {
        let now = unix_now();

        let store = RouteStore::open(
            StoreConfig {
                provider_id: "as64512.adv-global".to_string(),
                ..StoreConfig::default()
            },
            Vec::new(),
        )
        .await
        .unwrap();
        let advd_node = AdvdNode::new(store, ProviderAuthPolicy::Open).unwrap();
        let (advd_addr, _advd_task) =
            spawn_server(advd_node, "127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .await
                .unwrap();
        let advd_url = format!("http://{advd_addr}");
        let provider_portal = AdvdClient::new(&advd_url).unwrap();

        let domain = H2cDomain::new("#my-home").unwrap();
        let root = RootIdentity::generate().unwrap();
        let vlan_v4 = Ipv4Cidr::new(Ipv4Addr::new(10, 200, 42, 0), 24).unwrap();
        let home_lan: IpCidr = "192.168.1.0/24".parse().unwrap();

        let vlan_desc = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: Some(vlan_v4),
                routed_home_cidrs: vec![home_lan],
                dns_servers: vec!["192.168.1.1".parse().unwrap()],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 86_400,
            },
        )
        .unwrap();
        provider_portal.register_vlan(&vlan_desc).await.unwrap();

        let home_ike_id = "home-router@my-home.provider.vpn";
        let home_cert_hash = [0xa1; 32];
        let home_member = VlanMembershipCert::issue(
            &root,
            &vlan_desc,
            MembershipIssueParams {
                member_label: "home-router".to_string(),
                peer_identity: VpnPeerIdentity::IpsecIkev2 {
                    identity: home_ike_id.to_string(),
                    cert_sha256: Some(home_cert_hash),
                },
                role: VlanMemberRole::HomeGateway {
                    lan_cidrs: vec![home_lan],
                },
                assigned_ipv4: Ipv4Addr::new(10, 200, 42, 1),
                assigned_ipv6: root.ipv6_prefix().gateway_addr(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 86_400,
            },
        )
        .unwrap();

        let phone_wg_pk = [0xb2; 32];
        let phone_member = VlanMembershipCert::issue(
            &root,
            &vlan_desc,
            MembershipIssueParams {
                member_label: "phone-5g".to_string(),
                peer_identity: VpnPeerIdentity::WireGuard {
                    public_key: phone_wg_pk,
                },
                role: VlanMemberRole::Device,
                assigned_ipv4: Ipv4Addr::new(10, 200, 42, 10),
                assigned_ipv6: root.ipv6_prefix().device_addr(10).unwrap(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 86_400,
            },
        )
        .unwrap();

        let laptop_ovpn_cn = "travel-laptop";
        let laptop_ovpn_hash = [0xc3; 32];
        let laptop_member = VlanMembershipCert::issue(
            &root,
            &vlan_desc,
            MembershipIssueParams {
                member_label: "travel-laptop".to_string(),
                peer_identity: VpnPeerIdentity::OpenVpn {
                    common_name: laptop_ovpn_cn.to_string(),
                    cert_sha256: laptop_ovpn_hash,
                },
                role: VlanMemberRole::Device,
                assigned_ipv4: Ipv4Addr::new(10, 200, 42, 11),
                assigned_ipv6: root.ipv6_prefix().device_addr(11).unwrap(),
                capabilities: vec![
                    CapabilityRule::AllowEndpoint {
                        destination: "192.168.1.50/32".parse().unwrap(),
                        protocol: TransportProto::Tcp,
                        port_range: Some((445, 445)),
                    },
                    CapabilityRule::AllowEndpoint {
                        destination: "10.200.42.10/32".parse().unwrap(),
                        protocol: TransportProto::Udp,
                        port_range: Some((9000, 9000)),
                    },
                ],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 86_400,
            },
        )
        .unwrap();

        provider_portal.register_member(&home_member).await.unwrap();
        provider_portal.register_member(&phone_member).await.unwrap();
        provider_portal.register_member(&laptop_member).await.unwrap();

        let pop_chi_id = PopOperationalIdentity::generate("as64512.pop-chicago").unwrap();
        let pop_tyo_id = PopOperationalIdentity::generate("as64512.pop-tokyo").unwrap();
        let del_chi = root
            .delegate_pop(&pop_chi_id, 1, now - 10, now + 86_400)
            .unwrap();
        let del_tyo = root
            .delegate_pop(&pop_tyo_id, 1, now - 10, now + 86_400)
            .unwrap();

        let (chi_engine, _chi_loop) = CloudVlanPopEngine::start(
            pop_chi_id,
            AdvdClient::new(&advd_url).unwrap(),
            PopEngineConfig {
                provider_id: "as64512.provider".to_string(),
                trunk_bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertised_vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "198.51.100.1".parse().unwrap(),
                    port: 4500,
                    transport: VpnTransport::IpsecIkev2,
                    server_public_id: None,
                    region: Some("us-ord".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        chi_engine.install_pop_delegation(del_chi).await.unwrap();

        let (tyo_engine, _tyo_loop) = CloudVlanPopEngine::start(
            pop_tyo_id,
            AdvdClient::new(&advd_url).unwrap(),
            PopEngineConfig {
                provider_id: "as64512.provider".to_string(),
                trunk_bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertised_vpn_servers: vec![
                    AdvertisedVpnServer {
                        server_ip: "203.0.113.10".parse().unwrap(),
                        port: 51820,
                        transport: VpnTransport::WireGuard,
                        server_public_id: None,
                        region: Some("ap-tyo".to_string()),
                    },
                    AdvertisedVpnServer {
                        server_ip: "203.0.113.10".parse().unwrap(),
                        port: 1194,
                        transport: VpnTransport::OpenVpn,
                        server_public_id: None,
                        region: Some("ap-tyo".to_string()),
                    },
                ],
            },
        )
        .await
        .unwrap();
        tyo_engine.install_pop_delegation(del_tyo).await.unwrap();

        let chi_ipsec = IpsecStrongSwanPlugin::new(chi_engine);
        let tyo_wg = WireGuardServerPlugin::new("wg0", Arc::clone(&tyo_engine));
        let tyo_ovpn = OpenVpnServerPlugin::new(tyo_engine);

        let (_ipsec_cfg, mut home_tunnel_rx) = chi_ipsec
            .on_ike_auth(home_ike_id, Some(home_cert_hash))
            .await
            .unwrap();
        let (_wg_dir, mut phone_tunnel_rx) = tyo_wg.on_peer_handshake(phone_wg_pk).await.unwrap();
        let (_ovpn_ccd, _laptop_tunnel_rx) = tyo_ovpn
            .on_client_connect(laptop_ovpn_cn, laptop_ovpn_hash)
            .await
            .unwrap();

        // Commercial app searches `#my-home` and discovers both POPs' VPN Server IPs (198.51.100.1 & 203.0.113.10)!
        let search = MultiProviderSearchClient::new(vec![advd_url]).unwrap();
        let found = search
            .search_domain(&domain, Some(root.vlan_id()))
            .await
            .unwrap();
        assert!(found.server_ips.contains(&"198.51.100.1".parse().unwrap()));
        assert!(found.server_ips.contains(&"203.0.113.10".parse().unwrap()));

        let smb_pkt = build_ipv4_l4_packet(
            Ipv4Addr::new(10, 200, 42, 10),
            Ipv4Addr::new(192, 168, 1, 50),
            TransportProto::Tcp,
            51234,
            445,
            b"SMB2_TREE_CONNECT \\\\192.168.1.50\\media",
        );
        let outcome = tyo_wg.forward_packet(phone_wg_pk, &smb_pkt).await.unwrap();
        assert_eq!(
            outcome,
            ForwardOutcome::ForwardedToRemotePop {
                remote_pop_id: "as64512.pop-chicago".to_string()
            }
        );

        let delivered_to_home = tokio::time::timeout(Duration::from_secs(3), home_tunnel_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivered_to_home, smb_pkt);

        let app_sync_pkt = build_ipv4_l4_packet(
            Ipv4Addr::new(10, 200, 42, 11),
            Ipv4Addr::new(10, 200, 42, 10),
            TransportProto::Udp,
            40000,
            9000,
            b"COMMERCIAL_APP_LAN_SYNC_PING",
        );
        tyo_ovpn
            .forward_packet(laptop_ovpn_cn, laptop_ovpn_hash, &app_sync_pkt)
            .await
            .unwrap();
        let local_delivered = tokio::time::timeout(Duration::from_secs(1), phone_tunnel_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(local_delivered, app_sync_pkt);
    }

    #[tokio::test]
    async fn linux_kernel_dataplane_framed_l3_tunnel_and_pop_mx_inbound_relay() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let now = unix_now();
        let domain = H2cDomain::new("#my-home").unwrap();
        let root = RootIdentity::generate().unwrap();

        // 1. Start Advd + POP Engine and attach two live framed L3 tunnel streams (representing Linux TUN fds)
        let advd_node = AdvdNode::new(
            RouteStore::open(StoreConfig::default(), Vec::new())
                .await
                .unwrap(),
            ProviderAuthPolicy::Open,
        )
        .unwrap();
        let (advd_addr, _ah) =
            spawn_server(advd_node, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let advd_client = AdvdClient::new(&format!("http://{advd_addr}")).unwrap();

        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: Some("10.200.88.0/24".parse().unwrap()),
                routed_home_cidrs: vec!["192.168.88.0/24".parse().unwrap()],
                dns_servers: vec!["10.200.88.1".parse().unwrap()],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        advd_client.register_vlan(&vlan).await.unwrap();

        let peer_a = VpnPeerIdentity::WireGuard {
            public_key: [0x11; 32],
        };
        let peer_b = VpnPeerIdentity::WireGuard {
            public_key: [0x22; 32],
        };
        for (pid, ip_last, host_id, label) in [
            (peer_a.clone(), 1u8, 1u64, "home-gw"),
            (peer_b.clone(), 2u8, 2u64, "travel-phone"),
        ] {
            let cert = VlanMembershipCert::issue(
                &root,
                &vlan,
                MembershipIssueParams {
                    member_label: label.to_string(),
                    role: VlanMemberRole::Device,
                    peer_identity: pid,
                    assigned_ipv4: Ipv4Addr::new(10, 200, 88, ip_last),
                    assigned_ipv6: root.ipv6_prefix().device_addr(host_id).unwrap(),
                    capabilities: vec![CapabilityRule::DefaultDenyUnusedServices {
                        enabled_service_ports: vec![(TransportProto::Tcp, 9000)],
                    }],
                    epoch: 1,
                    issued_at_unix: now - 10,
                    expires_at_unix: now + 3600,
                },
            )
            .unwrap();
            advd_client.register_member(&cert).await.unwrap();
        }

        let pop_id = PopOperationalIdentity::generate("as64512.pop-den1").unwrap();
        let del = root
            .delegate_pop(&pop_id, 1, now - 10, now + 3600)
            .unwrap();
        let (engine, _th) = CloudVlanPopEngine::start(
            pop_id,
            advd_client,
            PopEngineConfig {
                provider_id: "provider-den".to_string(),
                trunk_bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertised_vpn_servers: Vec::new(),
            },
        )
        .await
        .unwrap();
        engine.install_pop_delegation(del).await.unwrap();

        let (mut tun_a_host, tun_a_pop) = tokio::io::duplex(65536);
        let (mut tun_b_host, tun_b_pop) = tokio::io::duplex(65536);

        let (sess_a, _ha) =
            attach_framed_l3_tunnel_stream(Arc::clone(&engine), peer_a.clone(), tun_a_pop)
                .await
                .unwrap();
        let (_sess_b, _hb) =
            attach_framed_l3_tunnel_stream(Arc::clone(&engine), peer_b.clone(), tun_b_pop)
                .await
                .unwrap();

        // Dry-run kernel dataplane sync produces VRF, WireGuard peer, and nftables scripts!
        let dp_rep = sync_peer_to_linux_kernel(
            &sess_a,
            &peer_a,
            Some("wg0"),
            &[CapabilityRule::DefaultDenyUnusedServices {
                enabled_service_ports: vec![(TransportProto::Tcp, 9000)],
            }],
            true,
        )
        .await;
        assert!(dp_rep.commands_planned.iter().any(|c| c.contains("type vrf")));
        assert!(dp_rep.commands_planned.iter().any(|c| c.contains("wg set wg0 peer")));
        assert!(dp_rep.nftables_script.contains("tcp dport 9000 accept"));

        // Inject raw IPv4 TCP:9000 packet into TUN A -> verify live delivery out of TUN B!
        let raw_ip = build_ipv4_l4_packet(
            Ipv4Addr::new(10, 200, 88, 1),
            Ipv4Addr::new(10, 200, 88, 2),
            TransportProto::Tcp,
            45000,
            9000,
            b"H2C_LIVE_TUN_DATAPLANE_FRAME",
        );
        tun_a_host
            .write_u16(raw_ip.len() as u16)
            .await
            .unwrap();
        tun_a_host.write_all(&raw_ip).await.unwrap();

        let out_len = tokio::time::timeout(Duration::from_secs(2), tun_b_host.read_u16())
            .await
            .unwrap()
            .unwrap();
        let mut out_pkt = vec![0u8; usize::from(out_len)];
        tun_b_host.read_exact(&mut out_pkt).await.unwrap();
        assert_eq!(out_pkt, raw_ip);

        // 2. Test POP Inbound Port-25 MX Relay (`PopMxInboundRelay`) tunneling into Home Cloud VLAN!
        let (mx_rx_tx, mut mx_rx_rx) =
            tokio::sync::mpsc::unbounded_channel::<(String, serde_json::Value)>();
        let home_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let home_addr = home_l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = home_l.accept().await {
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut hdr_line = String::new();
                let mut tok = String::new();
                let mut content_len = 0usize;
                loop {
                    hdr_line.clear();
                    if br.read_line(&mut hdr_line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hdr_line.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("x-h2c-mx-relay-token") {
                            tok = v.trim().to_string();
                        } else if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body_bytes = vec![0u8; content_len];
                let _ = br.read_exact(&mut body_bytes).await;
                let parsed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                let _ = mx_rx_tx.send((tok, parsed));
                let _ = w
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            }
        });

        let mx_relay = PopMxInboundRelay::new();
        mx_relay
            .register_domain_route(MxCloudVlanRoute {
                mail_domain: "smithfamily.org".to_string(),
                home_vlan_http_url: format!("http://{home_addr}"),
                mx_relay_token_hex: "deadbeefcafebabe0123456789abcdef".to_string(),
            })
            .await;
        let (mx_addr, _mx_h) = mx_relay
            .spawn_listener("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let mx_conn = tokio::net::TcpStream::connect(mx_addr).await.unwrap();
        let (mr, mut mw) = mx_conn.into_split();
        let mut mbr = BufReader::new(mr);
        let mut mline = String::new();
        mbr.read_line(&mut mline).await.unwrap();
        assert!(mline.starts_with("220"));

        mw.write_all(b"EHLO internet-mta.example\r\n").await.unwrap();
        loop {
            mline.clear();
            mbr.read_line(&mut mline).await.unwrap();
            if mline.starts_with("250 ") {
                break;
            }
        }
        mw.write_all(b"MAIL FROM:<sender@internet.example>\r\n")
            .await
            .unwrap();
        mline.clear();
        mbr.read_line(&mut mline).await.unwrap();
        assert!(mline.starts_with("250"));

        // Unregistered domain must be rejected with 550!
        mw.write_all(b"RCPT TO:<user@unknown.example>\r\n")
            .await
            .unwrap();
        mline.clear();
        mbr.read_line(&mut mline).await.unwrap();
        assert!(mline.starts_with("550"));

        // Opted-in home domain routes across Cloud VLAN!
        mw.write_all(b"RCPT TO:<ryan@smithfamily.org>\r\n")
            .await
            .unwrap();
        mline.clear();
        mbr.read_line(&mut mline).await.unwrap();
        assert!(mline.starts_with("250"));

        mw.write_all(b"DATA\r\n").await.unwrap();
        mline.clear();
        mbr.read_line(&mut mline).await.unwrap();
        assert!(mline.starts_with("354"));

        mw.write_all(b"Subject: Inbound MX Test\r\n\r\nHello Home Cloud!\r\n.\r\n")
            .await
            .unwrap();
        mline.clear();
        mbr.read_line(&mut mline).await.unwrap();
        assert!(mline.starts_with("250"));
        let _ = mw.write_all(b"QUIT\r\n").await;

        let (got_tok, got_json) = tokio::time::timeout(Duration::from_secs(2), mx_rx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_tok, "deadbeefcafebabe0123456789abcdef");
        assert!(got_json["raw_eml"].as_str().unwrap().contains("Inbound MX Test"));
    }
}
