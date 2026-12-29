//! # `h2c-core` — Home-to-Cloud Routing & Cloud VLAN Protocol Core
//!
//! Pure-Rust core implementation of **H2C (`H2C-SUITE-1-HYBRID-PQ`)** for **VPN Server Plugins**
//! (WireGuard, IPsec, and OpenVPN) and the **`h2c-advd`** BGP/DNS-like Advertisement Server:
//! - **Hybrid Classical + Post-Quantum Cryptography ([`crypto`]):**
//!   - Domain / Account Authority Signatures: `Ed448` (~224-bit classical) + `SLH-DSA-SHAKE-256f` (FIPS 205 stateless hash-based PQ)
//!   - POP Route & Trunk Signatures: `Ed448` + `ML-DSA-87` (FIPS 204 Category-5 lattice PQ)
//!   - POP-to-POP Key Encapsulation: `X448` + `ML-KEM-1024` (FIPS 203 Category-5 KEM)
//!   - Symmetric AEAD & KDF: `XChaCha20-Poly1305` & domain-separated `BLAKE3`
//! - **Account Naming & Dual-Stack Cloud VLAN Addressing ([`naming`]):**
//!   - `#domain` validation (`#my-home`), 256-bit `VlanId`, deterministic IPv6 `/48` ULA
//!     prefixes (`fdxx:xxxx:xxxx::/48`), and dual-stack `IpCidr` (IPv4 + IPv6) subnet math.
//! - **Provider Account Authority & POP Delegation ([`identity`]):**
//!   - `RootIdentity` delegating route advertisement & trunk authority to VPN POPs (`PopOperationalIdentity`).
//! - **Cloud VLAN Descriptors & Stock VPN Peer Membership ([`credential`]):**
//!   - `CloudVlanDescriptor` and `VlanMembershipCert` binding unmodified WireGuard pubkeys, IPsec IKEv2
//!     identities, and OpenVPN client certs to `#my-home`'s Cloud VLAN with L3/L4 `CapabilityRule` ACLs.
//! - **Per-POP Signed Route Announcements ([`routing`]):**
//!   - BGP/RPKI-style `SignedRouteAnnouncement` advertising which Cloud VLAN member `/32`, `/128`,
//!     and home LAN prefixes are currently hosted at each VPN POP.
//! - **POP-to-POP Hybrid-PQ Cloud VLAN Trunk ([`handshake`]):**
//!   - 3-flight mutual hybrid-PQ trunk handshake and anti-replay `TransportSession` bridging Cloud VLAN
//!     IP packets across geographically distributed VPN servers.

#![forbid(unsafe_code)]

pub mod agility;
pub mod cbor;
pub mod credential;
pub mod crypto;
pub mod error;
pub mod family;
pub mod h2cs;
pub mod handshake;
pub mod identity;
pub mod naming;
pub mod recovery;
pub mod root_zone;
pub mod routing;
pub mod x509_ca;

pub use agility::{
    CORPORATE_TLS_DANE_CTX, CorporateTlsDanePayload, CorporateTlsDaneRecord, HomeArpaEndpoints,
    SuiteId,
};
pub use credential::{
    CapabilityRule, CloudVlanDescriptor, CloudVlanParams, GUARDED_HOME_SERVICE_PORTS,
    MembershipIssueParams, RDP_DEFAULT_PORT, TrafficFlow, TransportProto, VlanMemberRole,
    VlanMembershipCert, VpnPeerIdentity,
};
pub use crypto::{
    HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HybridOpKeypair, HybridOpPublicKey,
    HybridOpSignature, HybridRootKeypair, HybridRootPublicKey, HybridRootSignature,
    HybridSharedSecret,
};
pub use error::{H2cError, Result};
pub use family::{
    DatabaseOptInGrant, DatabaseOptInPayload, FamilyMemberCert, FamilyMemberCertPayload,
    FamilyRole, GLOBAL_FAMILY_NAMESPACE, HomeFeatureService, ObjectStorageOptInGrant,
    ObjectStorageOptInPayload, RdpControlMode, RdpOptInGrant, RdpOptInPayload, StorageNamespace,
    validate_family_member_id,
};
pub use h2cs::{
    DbOperation, DbSchemaCapabilityPayload, DbSchemaCapabilityToken, H2cAuthorityHost, H2cScheme,
    H2cUri, H2csAppRequest, H2csAppResponse, H2csClientHandshake, H2csClientHello,
    H2csEncryptedRecord, H2csServerHello, H2csSession, ShareCapabilityGrant,
    ShareCapabilityPayload, SharePermission, accept_h2cs_client_hello, validate_isolated_db_name,
};
pub use handshake::{
    EncryptedTransportFrame, TransportSession, TrunkFinish, TrunkInit, TrunkInitiatorState,
    TrunkResponderState, TrunkResponse, TrunkRole,
};
pub use identity::{OperationalDelegation, PopOperationalIdentity, PopPublicBundle, RootIdentity};
pub use naming::{H2cDomain, IpCidr, Ipv4Cidr, Ipv6Cidr, Ipv6UlaPrefix, VlanId};
pub use recovery::{
    RecoveryMnemonic, SHAMIR_SHARE_PREFIX, ShamirRecoveryShare, combine_secret_shamir,
    split_secret_shamir,
};
pub use root_zone::{
    AccreditedVpnProvider, COMPACT_ROOT_PK_LEN, DOMAIN_COMMITMENT_CTX, DOMAIN_NS_ENVELOPE_CTX,
    DelegatedProviderNs, DomainAvailabilityStatus, DomainCommitment, DomainRegistrationState,
    ProviderDirectoryPayload, RENEWAL_GRACE_PERIOD_SECS, RootLogEntry, RootZoneClaim,
    RootZoneClaimPayload, RootZoneLog, SignedProviderDirectory, SignedTreeHead, TreeHeadPayload,
    WitnessCosignature, compute_domain_ns_key, format_h2c_dns_txt, parse_h2c_dns_txt,
};
pub use routing::{
    AdvertisedVpnServer, PopTrunkEndpoint, PublishRouteParams, SignedRouteAnnouncement,
    VpnTransport,
};
pub use x509_ca::{
    IssuedX509Cert, TlsLeafKeyMaterial, X509CaAuthority, ZeroKnowledgeCertRequest,
    ZeroKnowledgeCertRequestPayload,
};

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn domain_parsing_key_serialization_and_dual_stack_cloud_vlan_addressing() {
        let domain = H2cDomain::parse_normalized("  #My-Home  ").expect("normalized domain");
        assert_eq!(domain.as_str(), "#my-home");

        let root = RootIdentity::generate().expect("root keygen");
        let root_secret = root.to_secret_cbor().expect("serialize root secret");
        let reloaded_root = RootIdentity::from_secret_cbor(&root_secret).expect("reload root");
        assert_eq!(root.vlan_id(), reloaded_root.vlan_id());

        let pop = PopOperationalIdentity::generate("as64512.pop-nyc1").unwrap();
        let pop_secret = pop.to_secret_cbor().unwrap();
        let reloaded_pop = PopOperationalIdentity::from_secret_cbor(&pop_secret).unwrap();
        assert_eq!(pop.pop_id(), reloaded_pop.pop_id());
        assert_eq!(pop.signing_public_key(), reloaded_pop.signing_public_key());
        assert_eq!(pop.kem_public_key(), reloaded_pop.kem_public_key());

        let home_lan: IpCidr = "192.168.1.0/24".parse().unwrap();
        assert!(home_lan.contains("192.168.1.50".parse::<IpAddr>().unwrap()));
        assert!(!home_lan.contains("192.168.2.50".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn hybrid_crypto_enforces_both_classical_and_post_quantum_components() {
        let op = HybridOpKeypair::generate().unwrap();
        let msg = b"pop-route-origin-authorization";
        let sig = op.sign(b"H2C-TEST-OP", msg).unwrap();
        op.public_key().verify(b"H2C-TEST-OP", msg, &sig).unwrap();

        let mut bad_ed = sig.clone();
        bad_ed.ed448[0] ^= 0xff;
        assert!(op.public_key().verify(b"H2C-TEST-OP", msg, &bad_ed).is_err());

        let mut bad_pq = sig.clone();
        bad_pq.ml_dsa[10] ^= 0xff;
        assert!(op.public_key().verify(b"H2C-TEST-OP", msg, &bad_pq).is_err());

        let root = HybridRootKeypair::generate().unwrap();
        let root_sig = root.sign(b"H2C-TEST-ROOT", msg).unwrap();
        root.public_key()
            .verify(b"H2C-TEST-ROOT", msg, &root_sig)
            .unwrap();

        let kem = HybridKemKeypair::generate().unwrap();
        let (ss_enc, ct) = kem.public_key().encapsulate().unwrap();
        let ss_dec = kem.decapsulate(&ct).unwrap();
        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
    }

    #[test]
    fn cloud_vlan_stock_vpn_peers_and_pop_to_pop_pq_trunk() {
        let domain = H2cDomain::new("#my-home").unwrap();
        let root = RootIdentity::generate().unwrap();
        let home_lan: IpCidr = "192.168.50.0/24".parse().unwrap();

        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: domain.clone(),
                ipv4_cidr: Some("10.200.42.0/24".parse().unwrap()),
                routed_home_cidrs: vec![home_lan],
                dns_servers: vec!["10.200.42.1".parse().unwrap()],
                epoch: 1,
                issued_at_unix: T0,
                expires_at_unix: T0 + 86_400 * 365,
            },
        )
        .unwrap();
        vlan.verify(1, T0 + 10).unwrap();

        let home_router_cert = VlanMembershipCert::issue(
            &root,
            &vlan,
            MembershipIssueParams {
                member_label: "home-router-ipsec".to_string(),
                peer_identity: VpnPeerIdentity::IpsecIkev2 {
                    identity: "router@my-home.vpn".to_string(),
                    cert_sha256: Some([0x11; 32]),
                },
                role: VlanMemberRole::HomeGateway {
                    lan_cidrs: vec![home_lan],
                },
                assigned_ipv4: "10.200.42.1".parse().unwrap(),
                assigned_ipv6: root.ipv6_prefix().gateway_addr(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: T0,
                expires_at_unix: T0 + 86_400 * 90,
            },
        )
        .unwrap();

        let phone_cert = VlanMembershipCert::issue(
            &root,
            &vlan,
            MembershipIssueParams {
                member_label: "ryan-phone-wg".to_string(),
                peer_identity: VpnPeerIdentity::WireGuard {
                    public_key: [0x22; 32],
                },
                role: VlanMemberRole::Device,
                assigned_ipv4: "10.200.42.10".parse().unwrap(),
                assigned_ipv6: root.ipv6_prefix().device_addr(10).unwrap(),
                capabilities: vec![CapabilityRule::AllowEndpoint {
                    destination: "192.168.50.20/32".parse().unwrap(),
                    protocol: TransportProto::Tcp,
                    port_range: Some((445, 445)),
                }],
                epoch: 1,
                issued_at_unix: T0,
                expires_at_unix: T0 + 86_400 * 90,
            },
        )
        .unwrap();
        home_router_cert.verify(root.public_key(), 1, T0 + 10).unwrap();
        phone_cert.verify(root.public_key(), 1, T0 + 10).unwrap();

        let pop_chi = PopOperationalIdentity::generate("as64512.pop-chicago").unwrap();
        let pop_tyo = PopOperationalIdentity::generate("as64512.pop-tokyo").unwrap();
        let del_chi = root.delegate_pop(&pop_chi, 1, T0, T0 + 86_400).unwrap();
        let del_tyo = root.delegate_pop(&pop_tyo, 1, T0, T0 + 86_400).unwrap();

        let sra_chi = SignedRouteAnnouncement::publish(
            &pop_chi,
            PublishRouteParams {
                provider_id: "as64512".to_string(),
                domain,
                delegation: del_chi.clone(),
                vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "198.51.100.1".parse().unwrap(),
                    port: 4500,
                    transport: VpnTransport::IpsecIkev2,
                    server_public_id: Some("chi1.vpn.example.com".to_string()),
                    region: Some("us-ord".to_string()),
                }],
                advertised_prefixes: home_router_cert.advertised_member_prefixes(),
                trunk_addr: "198.51.100.1:51880".to_string(),
                active_transports: vec![VpnTransport::IpsecIkev2],
                sequence: 1,
                issued_at_unix: T0,
                expires_at_unix: T0 + 3600,
            },
        )
        .unwrap();
        sra_chi.verify(Some(root.vlan_id()), 1, None, T0 + 10).unwrap();

        let (tyo_init_state, flight1) = TrunkInitiatorState::initiate(
            *root.vlan_id(),
            &pop_tyo,
            "as64512.pop-chicago",
            &sra_chi.payload.delegation.payload.pop_kem_pk,
        )
        .unwrap();

        let (chi_resp_state, flight2) =
            TrunkResponderState::respond(&flight1, &pop_chi, &del_chi, 1, T0 + 10).unwrap();

        let (flight3, mut tyo_trunk) = tyo_init_state
            .complete(&flight2, &pop_tyo, &del_tyo, 1, T0 + 10)
            .unwrap();

        let mut chi_trunk = chi_resp_state.finalize(&flight3, 1, T0 + 10).unwrap();
        assert_eq!(tyo_trunk.session_id(), chi_trunk.session_id());

        let frame = tyo_trunk
            .encrypt_packet(b"IPv4[10.200.42.10 -> 192.168.50.20:445 SMB2 NEGOTIATE]")
            .unwrap();
        let dec = chi_trunk.decrypt_packet(&frame).unwrap();
        assert_eq!(dec, b"IPv4[10.200.42.10 -> 192.168.50.20:445 SMB2 NEGOTIATE]");
    }

    #[test]
    fn zero_knowledge_24_word_mnemonic_and_shamir_secret_sharing_recovery() {
        // 1. 24-word checksummed mnemonic deterministically reconstructs RootIdentity & VlanId
        let (root_orig, mnemonic) = RootIdentity::generate_with_mnemonic().unwrap();
        assert_eq!(mnemonic.words().len(), 24);
        let root_recovered = RootIdentity::from_mnemonic_phrase(mnemonic.phrase()).unwrap();
        assert_eq!(root_orig.vlan_id(), root_recovered.vlan_id());
        assert_eq!(root_orig.public_key(), root_recovered.public_key());

        let sig = root_recovered
            .sign_root(b"H2C-RECOVERY-TEST", b"recovered-home-key")
            .unwrap();
        root_orig
            .public_key()
            .verify(b"H2C-RECOVERY-TEST", b"recovered-home-key", &sig)
            .unwrap();

        // Corrupting a word order/checksum must fail cleanly
        let mut swapped_words = mnemonic.words();
        swapped_words.swap(0, 23);
        let swapped_phrase = swapped_words.join(" ");
        if swapped_phrase != mnemonic.phrase() {
            assert!(RootIdentity::from_mnemonic_phrase(&swapped_phrase).is_err());
        }

        // 2. 2-of-3 & 3-of-5 Shamir Secret Sharing over GF(2^8) works on ANY existing RootIdentity
        let existing_root = RootIdentity::generate().unwrap();
        let shares = existing_root
            .split_shamir(2, 3, "#my-home RootIdentity")
            .unwrap();
        assert_eq!(shares.len(), 3);

        // Encode/decode compact `h2c-share1-...` strings and reconstruct from shares #1 and #3
        let s1 = ShamirRecoveryShare::decode_compact(&shares[0].encode_compact().unwrap()).unwrap();
        let s3 = ShamirRecoveryShare::decode_compact(&shares[2].encode_compact().unwrap()).unwrap();

        // 1 share alone must fail
        assert!(RootIdentity::recover_from_shamir(std::slice::from_ref(&s1)).is_err());

        // Any 2 shares reconstruct the exact post-quantum RootIdentity
        let shamir_recovered = RootIdentity::recover_from_shamir(&[s3, s1]).unwrap();
        assert_eq!(existing_root.vlan_id(), shamir_recovered.vlan_id());
        assert_eq!(existing_root.public_key(), shamir_recovered.public_key());
    }
}
