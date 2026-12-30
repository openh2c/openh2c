//! Async H2C Advertisement Server client (`AdvdClient`) and Cross-Provider Commercial Application
//! Search SDK (`MultiProviderSearchClient`).
//!
//! - [`AdvdClient`]: Used by WireGuard, IPsec, and OpenVPN server plugins (`h2c-popd`,
//!   `libh2c_openvpn_plugin.so`), `h2c-admin`, and inter-provider `h2c-advd` federation.
//! - [`MultiProviderSearchClient`]: Used by commercial applications to search advertisements across
//!   **multiple VPN providers** in parallel for the same `#domain` (e.g. `#my-home`), verifying all
//!   `Ed448 + SLH-DSA-SHAKE-256f` and `Ed448 + ML-DSA-87` signatures and returning every verified
//!   VPN server IP address hosting `#my-home`.

use std::{collections::BTreeSet, net::IpAddr, time::Duration};

use h2c_core::{
    AdvertisedVpnServer, CloudVlanDescriptor, H2cDomain, RootLogEntry, RootZoneClaim, RootZoneLog,
    SignedRouteAnnouncement, VlanId, VlanMembershipCert, VpnPeerIdentity,
    cbor::{from_cbor_bytes, to_canonical_cbor},
};
use reqwest::{RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use tokio::task::JoinSet;

use crate::{
    auth::{PROVIDER_TOKEN_HEADER, ProviderAuthToken},
    error::{AdvdError, ApiErrorBody, Result},
    store::{normalize_peer_url, unix_now},
    types::{
        AdvdStatus, AuthenticatedPeerContext, CloudVlanRib, DomainSearchResponse,
        FederationAnnouncement, MultiProviderDomainSearchResult, PeerRegistration, PublishAck,
        VerifiedProviderServerHit,
    },
};

const MIME_CBOR: &str = "application/cbor";

#[derive(Clone, Debug)]
struct ProviderCredentials {
    shared_secret: [u8; 32],
    caller_id: String,
}

/// Strongly-typed async CBOR client for an `h2c-advd` server.
#[derive(Clone, Debug)]
pub struct AdvdClient {
    base_url: String,
    http: reqwest::Client,
    creds: Option<ProviderCredentials>,
}

impl AdvdClient {
    /// Construct a new client pointing at `base_url` (e.g. `"http://127.0.0.1:8472"`).
    pub fn new(base_url: &str) -> Result<Self> {
        let normalized = normalize_peer_url(base_url)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        Ok(Self {
            base_url: normalized,
            http,
            creds: None,
        })
    }

    /// Construct a client reusing an existing `reqwest::Client` connection pool.
    #[must_use]
    pub fn with_http_client(base_url: &str, http: reqwest::Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
            creds: None,
        }
    }

    /// Configure automatic `X-H2C-Provider-Token` signing on protected control-plane requests.
    #[must_use]
    pub fn with_provider_secret(
        mut self,
        shared_secret: [u8; 32],
        caller_id: impl Into<String>,
    ) -> Self {
        self.creds = Some(ProviderCredentials {
            shared_secret,
            caller_id: caller_id.into(),
        });
        self
    }

    /// Borrow the normalized base URL of this advertisement server.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn attach_auth(&self, req: RequestBuilder) -> Result<RequestBuilder> {
        let Some(creds) = &self.creds else {
            return Ok(req);
        };
        let now = unix_now();
        let token =
            ProviderAuthToken::issue(&creds.shared_secret, &creds.caller_id, now, now + 300)?;
        Ok(req.header(PROVIDER_TOKEN_HEADER, token.to_header_value()?))
    }

    /// Query `GET /v1/status`.
    pub async fn status(&self) -> Result<AdvdStatus> {
        let resp = self
            .http
            .get(format!("{}/v1/status", self.base_url))
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// List all VPN server IP endpoints configured in this provider's advertisement list.
    pub async fn list_provider_servers(&self) -> Result<Vec<AdvertisedVpnServer>> {
        let resp = self
            .http
            .get(format!("{}/v1/provider/servers", self.base_url))
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Add a VPN server IP endpoint (`server_ip`, `port`, `transport`) to this provider's advertisement list.
    pub async fn add_provider_server(
        &self,
        server: &AdvertisedVpnServer,
    ) -> Result<Vec<AdvertisedVpnServer>> {
        let body = to_canonical_cbor(server)?;
        let req = self
            .http
            .put(format!("{}/v1/provider/servers", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Remove a VPN server IP address from this provider's advertisement list.
    pub async fn remove_provider_server_ip(
        &self,
        server_ip: IpAddr,
    ) -> Result<Vec<AdvertisedVpnServer>> {
        let req = self
            .http
            .delete(format!("{}/v1/provider/servers/{server_ip}", self.base_url))
            .header(reqwest::header::ACCEPT, MIME_CBOR);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Publicly search advertisements for `domain` on this VPN provider (`GET /v1/search/domain/{label}`).
    pub async fn search_domain(&self, domain: &H2cDomain) -> Result<DomainSearchResponse> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/search/domain/{}",
                self.base_url,
                domain.label()
            ))
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Submit a global `#domain` [`RootZoneClaim`] (`#my-home` -> 121B RootPublicKey + `NS` delegations)
    /// to an H2C Root Zone server (`PUT /v1/root/claims`).
    pub async fn submit_root_zone_claim(&self, claim: &RootZoneClaim) -> Result<RootLogEntry> {
        let body = to_canonical_cbor(claim)?;
        let resp = self
            .http
            .put(format!("{}/v1/root/claims", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body)
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Submit a privacy-preserving [`RootZoneClaim`] to the OpenH2C Global Registry
    /// (`PUT /v1/domains/claims` at `https://api.openh2c.org`), attaching a keyed-`BLAKE3`
    /// `X-H2C-Registrar-Token` when `registrar_secret` is provided.
    pub async fn submit_registry_domain_claim(
        &self,
        claim: &RootZoneClaim,
        registrar_secret: &[u8; 32],
        caller_id: &str,
    ) -> Result<RootLogEntry> {
        let now = unix_now();
        let token = ProviderAuthToken::issue(registrar_secret, caller_id, now, now + 120)?;
        let token_hex = token.to_header_value()?;
        let body = to_canonical_cbor(claim)?;
        let resp = self
            .http
            .put(format!("{}/v1/domains/claims", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .header("x-h2c-registrar-token", token_hex)
            .body(body)
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Fetch and audit the full H2C Root Zone Transparency Log (`GET /v1/root/log`).
    pub async fn fetch_verified_root_zone_log(&self) -> Result<RootZoneLog> {
        let resp = self
            .http
            .get(format!("{}/v1/root/log", self.base_url))
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        let log: RootZoneLog = decode_cbor_response(resp).await?;
        let now = unix_now();
        log.verify_full_chain(now)?;
        Ok(log)
    }

    /// Register a federated peer URL via `POST /v1/peers`.
    pub async fn register_peer(&self, peer_url: &str) -> Result<Vec<String>> {
        let body = to_canonical_cbor(&PeerRegistration {
            peer_url: peer_url.to_string(),
        })?;
        let req = self
            .http
            .post(format!("{}/v1/peers", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Register or update an account's [`CloudVlanDescriptor`] via `PUT /v1/vlans`.
    pub async fn register_vlan(&self, vlan: &CloudVlanDescriptor) -> Result<PublishAck> {
        let body = to_canonical_cbor(vlan)?;
        let req = self
            .http
            .put(format!("{}/v1/vlans", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Register an unmodified VPN peer's [`VlanMembershipCert`] via `PUT /v1/vlans/members`.
    pub async fn register_member(&self, cert: &VlanMembershipCert) -> Result<PublishAck> {
        let body = to_canonical_cbor(cert)?;
        let req = self
            .http
            .put(format!("{}/v1/vlans/members", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Authenticate a connecting stock WireGuard, IPsec, or OpenVPN peer via `GET /v1/peers/lookup/{key}`.
    pub async fn authenticate_vpn_peer(
        &self,
        peer: &VpnPeerIdentity,
    ) -> Result<AuthenticatedPeerContext> {
        self.lookup_peer_internal(&peer.lookup_key(), false).await
    }

    /// Local-only peer lookup used between peering `h2c-advd` nodes.
    pub async fn lookup_peer_by_key_local_only(
        &self,
        lookup_key: &[u8; 32],
    ) -> Result<AuthenticatedPeerContext> {
        self.lookup_peer_internal(lookup_key, true).await
    }

    async fn lookup_peer_internal(
        &self,
        lookup_key: &[u8; 32],
        local_only: bool,
    ) -> Result<AuthenticatedPeerContext> {
        let suffix = if local_only { "?local_only=true" } else { "" };
        let url = format!(
            "{}/v1/peers/lookup/{}{suffix}",
            self.base_url,
            hex::encode(lookup_key)
        );
        let req = self.http.get(url).header(reqwest::header::ACCEPT, MIME_CBOR);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Publish a POP's [`SignedRouteAnnouncement`] via `PUT /v1/routes/pop`.
    pub async fn publish_pop_sra(&self, sra: &SignedRouteAnnouncement) -> Result<PublishAck> {
        let body = to_canonical_cbor(sra)?;
        let req = self
            .http
            .put(format!("{}/v1/routes/pop", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Resolve `#my-home`'s multi-POP [`CloudVlanRib`] by [`VlanId`].
    pub async fn resolve_rib_by_vlan_id(&self, vlan_id: &VlanId) -> Result<CloudVlanRib> {
        self.get_rib_vlan(vlan_id, false).await
    }

    /// Local-only RIB query by [`VlanId`].
    pub async fn resolve_rib_by_vlan_id_local_only(
        &self,
        vlan_id: &VlanId,
    ) -> Result<CloudVlanRib> {
        self.get_rib_vlan(vlan_id, true).await
    }

    async fn get_rib_vlan(&self, vlan_id: &VlanId, local_only: bool) -> Result<CloudVlanRib> {
        let suffix = if local_only { "?local_only=true" } else { "" };
        let url = format!("{}/v1/routes/vlan/{vlan_id}{suffix}", self.base_url);
        let req = self.http.get(url).header(reqwest::header::ACCEPT, MIME_CBOR);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Resolve `#my-home`'s multi-POP [`CloudVlanRib`] by [`H2cDomain`].
    pub async fn resolve_rib_by_domain(&self, domain: &H2cDomain) -> Result<CloudVlanRib> {
        self.get_rib_domain(domain, false).await
    }

    /// Local-only RIB query by [`H2cDomain`].
    pub async fn resolve_rib_by_domain_local_only(
        &self,
        domain: &H2cDomain,
    ) -> Result<CloudVlanRib> {
        self.get_rib_domain(domain, true).await
    }

    async fn get_rib_domain(
        &self,
        domain: &H2cDomain,
        local_only: bool,
    ) -> Result<CloudVlanRib> {
        let suffix = if local_only { "?local_only=true" } else { "" };
        let url = format!(
            "{}/v1/routes/domain/{}{suffix}",
            self.base_url,
            domain.label()
        );
        let req = self.http.get(url).header(reqwest::header::ACCEPT, MIME_CBOR);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }

    /// Push a BGP-like [`FederationAnnouncement`] to a peering `h2c-advd` node.
    pub async fn push_federation_announcement(
        &self,
        announcement: &FederationAnnouncement,
    ) -> Result<PublishAck> {
        let body = to_canonical_cbor(announcement)?;
        let req = self
            .http
            .post(format!("{}/v1/federation/announce", self.base_url))
            .header(reqwest::header::CONTENT_TYPE, MIME_CBOR)
            .header(reqwest::header::ACCEPT, MIME_CBOR)
            .body(body);
        let resp = self
            .attach_auth(req)?
            .send()
            .await
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        decode_cbor_response(resp).await
    }
}

/// Multi-provider discovery client used by commercial applications to search advertisements
/// across **multiple independent VPN providers** for the same `#domain` (e.g. `#my-home`).
#[derive(Clone, Debug)]
pub struct MultiProviderSearchClient {
    provider_urls: Vec<String>,
    http: reqwest::Client,
}

impl MultiProviderSearchClient {
    /// Configure a multi-provider search client with one or more VPN providers' `h2c-advd` URLs.
    pub fn new(provider_advd_urls: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut urls = Vec::new();
        for raw in provider_advd_urls {
            let norm = normalize_peer_url(&raw)?;
            if !urls.contains(&norm) {
                urls.push(norm);
            }
        }
        if urls.is_empty() {
            return Err(AdvdError::BadRequest(
                "MultiProviderSearchClient requires at least one provider URL".to_string(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|e| AdvdError::Transport(e.to_string()))?;
        Ok(Self {
            provider_urls: urls,
            http,
        })
    }

    /// Search all configured VPN providers in parallel for `domain`, cryptographically verifying
    /// every `CloudVlanDescriptor` (`Ed448 + SLH-DSA-SHAKE-256f`) and POP `SignedRouteAnnouncement`
    /// (`Ed448 + ML-DSA-87`) against `expected_vlan_id` (or consistent cryptographic key continuity
    /// across providers), and returning all verified VPN server IP addresses.
    pub async fn search_domain(
        &self,
        domain: &H2cDomain,
        expected_vlan_id: Option<&VlanId>,
    ) -> Result<MultiProviderDomainSearchResult> {
        let mut join_set = JoinSet::new();
        for url in &self.provider_urls {
            let client = AdvdClient::with_http_client(url, self.http.clone());
            let dom = domain.clone();
            join_set.spawn(async move { client.search_domain(&dom).await });
        }

        let now = unix_now();
        let mut authoritative_vlan_id: Option<VlanId> = expected_vlan_id.copied();
        let mut verified_descriptor: Option<CloudVlanDescriptor> = None;
        let mut server_ips = BTreeSet::new();
        let mut hits = BTreeSet::new();
        let mut responding_providers = BTreeSet::new();

        while let Some(joined) = join_set.join_next().await {
            let Ok(Ok(bundle)) = joined else {
                continue;
            };
            if &bundle.domain != domain {
                continue;
            }

            // Verify optional CloudVlanDescriptor first
            let mut provider_verified_vlan: Option<VlanId> = None;
            if let Some(desc) = &bundle.descriptor {
                let skew_now = now.max(desc.payload.issued_at_unix);
                if desc.payload.domain == *domain
                    && now < desc.payload.expires_at_unix
                    && desc.verify(0, skew_now).is_ok()
                {
                    if let Some(expected) = authoritative_vlan_id {
                        if desc.payload.vlan_id != expected {
                            // Rogue/conflicting provider attempting to spoof `#my-home` -> skip!
                            continue;
                        }
                    } else {
                        authoritative_vlan_id = Some(desc.payload.vlan_id);
                    }
                    provider_verified_vlan = Some(desc.payload.vlan_id);
                    if verified_descriptor.is_none() {
                        verified_descriptor = Some(desc.clone());
                    }
                }
            }

            // Verify each POP's SignedRouteAnnouncement and harvest its signed VPN server IPs
            let mut provider_had_valid_record = provider_verified_vlan.is_some();
            for fed_route in bundle.pop_routes {
                let sra = &fed_route.sra;
                if &sra.payload.domain != domain || sra.is_withdrawal() {
                    continue;
                }
                let skew_now = now.max(sra.payload.issued_at_unix);
                if now >= sra.payload.expires_at_unix
                    || sra
                        .verify(authoritative_vlan_id.as_ref(), 0, None, skew_now)
                        .is_err()
                {
                    continue;
                }
                if authoritative_vlan_id.is_none() {
                    authoritative_vlan_id = Some(sra.payload.vlan_id);
                }
                provider_had_valid_record = true;

                for srv in &sra.payload.vpn_servers {
                    server_ips.insert(srv.server_ip);
                    hits.insert(VerifiedProviderServerHit {
                        provider_id: sra.payload.provider_id.clone(),
                        pop_id: Some(sra.payload.pop_id.clone()),
                        server: srv.clone(),
                        advertised_prefixes: sra.payload.advertised_prefixes.clone(),
                        as_path: fed_route.as_path.clone(),
                    });
                }
            }

            // Also harvest provider-level advertised server IPs if this provider holds a verified
            // cryptographic authorization (CloudVlanDescriptor or valid POP SRA) for `#domain`!
            if provider_had_valid_record {
                responding_providers.insert(bundle.provider_id.clone());
                let default_prefixes = verified_descriptor
                    .as_ref()
                    .map(CloudVlanDescriptor::all_vlan_cidrs)
                    .unwrap_or_default();
                for srv in bundle.provider_servers {
                    if srv.validate().is_ok() {
                        server_ips.insert(srv.server_ip);
                        hits.insert(VerifiedProviderServerHit {
                            provider_id: bundle.provider_id.clone(),
                            pop_id: None,
                            server: srv,
                            advertised_prefixes: default_prefixes.clone(),
                            as_path: vec![bundle.provider_id.clone()],
                        });
                    }
                }
            }
        }

        let Some(vlan_id) = authoritative_vlan_id else {
            return Err(AdvdError::NotFound(format!(
                "no cryptographically verified advertisements found across {} providers for {domain}",
                self.provider_urls.len()
            )));
        };

        Ok(MultiProviderDomainSearchResult {
            domain: domain.clone(),
            vlan_id,
            descriptor: verified_descriptor,
            server_ips: server_ips.into_iter().collect(),
            hits: hits.into_iter().collect(),
            responding_providers: responding_providers.into_iter().collect(),
        })
    }
}

async fn decode_cbor_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AdvdError::Transport(e.to_string()))?;

    if status.is_success() {
        return from_cbor_bytes(&bytes).map_err(AdvdError::Protocol);
    }

    let detail = serde_json::from_slice::<ApiErrorBody>(&bytes)
        .map(|b| format!("{}: {}", b.code, b.message))
        .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned());

    match status {
        StatusCode::NOT_FOUND => Err(AdvdError::NotFound(detail)),
        StatusCode::UNAUTHORIZED => Err(AdvdError::Unauthorized(detail)),
        StatusCode::BAD_REQUEST => Err(AdvdError::BadRequest(detail)),
        _ => Err(AdvdError::Transport(format!("HTTP {status}: {detail}"))),
    }
}
