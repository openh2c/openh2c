//! Axum HTTP/2 + CBOR/JSON server, provider server-IP advertisement management, public
//! commercial-application domain search, and BGP-like inter-provider federation for `h2c-advd`.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use h2c_core::{
    AdvertisedVpnServer, CloudVlanDescriptor, H2cDomain, RootZoneClaim, SignedRouteAnnouncement,
    VlanId, VlanMembershipCert,
    cbor::{MAX_CBOR_SIZE, from_cbor_bytes, to_canonical_cbor},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::{
    auth::{PROVIDER_TOKEN_HEADER, ProviderAuthPolicy},
    client::AdvdClient,
    error::{AdvdError, Result},
    store::{RouteStore, unix_now},
    types::{
        AdvdStatus, DEFAULT_FEDERATION_HOP_LIMIT, FederatedEntry, FederationAnnouncement,
        IngestOutcome, PeerRegistration, PublishAck,
    },
};

const MIME_CBOR: &str = "application/cbor";
const MIME_JSON: &str = "application/json";

/// Shared runtime state of an `h2c-advd` advertisement server node.
pub struct AdvdNode {
    pub store: RouteStore,
    pub auth_policy: ProviderAuthPolicy,
    pub http_client: reqwest::Client,
}

impl AdvdNode {
    /// Construct a new [`AdvdNode`] wrapping a [`RouteStore`] and [`ProviderAuthPolicy`].
    pub fn new(store: RouteStore, auth_policy: ProviderAuthPolicy) -> Result<Arc<Self>> {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| AdvdError::Transport(e.to_string()))?;

        Ok(Arc::new(Self {
            store,
            auth_policy,
            http_client,
        }))
    }

    fn verify_request_auth(&self, headers: &HeaderMap, now_unix: u64) -> Result<()> {
        let raw = headers
            .get(PROVIDER_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok());
        self.auth_policy.verify_header(raw, now_unix)
    }

    fn build_peer_client(&self, peer_url: &str) -> AdvdClient {
        let client = AdvdClient::with_http_client(peer_url, self.http_client.clone());
        match &self.auth_policy {
            ProviderAuthPolicy::Open => client,
            ProviderAuthPolicy::RequireToken { shared_secret } => {
                client.with_provider_secret(*shared_secret, self.store.provider_id().to_string())
            }
        }
    }

    /// Spawn a background task that periodically reaps expired POP routes every `interval`.
    pub fn spawn_reaper(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                match node.store.reap_expired(unix_now()).await {
                    Ok(reaped) if reaped > 0 => {
                        debug!(
                            provider = node.store.provider_id(),
                            reaped, "reaped expired POP route entries"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(
                            provider = node.store.provider_id(),
                            %err,
                            "error persisting state after route expiration reap"
                        );
                    }
                }
            }
        })
    }

    /// Asynchronously propagate a newly accepted Cloud VLAN / POP route announcement to federated peers.
    pub fn propagate_announcement(self: &Arc<Self>, announcement: FederationAnnouncement) {
        if announcement.hop_limit == 0 {
            return;
        }
        let node = Arc::clone(self);
        tokio::spawn(async move {
            let peers = node.store.list_peers().await;
            for peer_url in peers {
                let client = node.build_peer_client(&peer_url);
                if let Err(err) = client.push_federation_announcement(&announcement).await {
                    debug!(
                        local_provider = node.store.provider_id(),
                        %peer_url,
                        %err,
                        "federation announcement push to peer did not complete"
                    );
                }
            }
        });
    }
}

/// Build the full `axum::Router` for an [`AdvdNode`].
pub fn build_router(node: Arc<AdvdNode>) -> Router {
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/status", get(handle_status))
        // Zero-Knowledge H2C Global Root Zone & Commercial App Discovery endpoints
        // (note: no public zonefile endpoint exists — home #domains remain strictly private!):
        .route("/v1/root/claims", put(handle_submit_root_claim))
        .route("/v1/root/log", get(handle_get_root_log))
        .route("/v1/provider/servers", get(handle_list_provider_servers).put(handle_add_provider_server))
        .route("/v1/provider/servers/{server_ip}", delete(handle_remove_provider_server))
        .route("/v1/search/domain/{domain}", get(handle_public_search_domain))
        // Provider / POP / Federation control-plane endpoints:
        .route("/v1/peers", get(handle_list_peers).post(handle_add_peer))
        .route("/v1/vlans", put(handle_register_vlan))
        .route("/v1/vlans/members", put(handle_register_member))
        .route(
            "/v1/peers/lookup/{lookup_key}",
            get(handle_lookup_vpn_peer),
        )
        .route("/v1/routes/pop", put(handle_publish_pop_route))
        .route("/v1/routes/vlan/{vlan_id}", get(handle_get_by_vlan_id))
        .route("/v1/routes/domain/{domain}", get(handle_get_by_domain))
        .route("/v1/federation/announce", post(handle_federation_announce))
        .layer(DefaultBodyLimit::max(MAX_CBOR_SIZE))
        .with_state(node)
}

/// Bind a TCP listener and serve `h2c-advd` in the background.
pub async fn spawn_server(
    node: Arc<AdvdNode>,
    bind_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| AdvdError::Transport(format!("bind {bind_addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| AdvdError::Transport(format!("local_addr: {e}")))?;
    let router = build_router(node);
    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            warn!(%err, "h2c-advd HTTP server exited with error");
        }
    });
    Ok((local_addr, handle))
}

#[derive(Debug, Default, Deserialize)]
struct LookupQuery {
    #[serde(default)]
    local_only: bool,
}

async fn handle_health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn handle_submit_root_claim(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let claim: RootZoneClaim = decode_request_body(&headers, &body)?;
    let entry = node.store.submit_root_zone_claim(claim, unix_now()).await?;
    info!(
        provider = node.store.provider_id(),
        index = entry.index,
        commitment = %entry.claim.payload.domain_commitment,
        vlan_id = %entry.claim.payload.vlan_id,
        "committed blinded H2C Root Zone domain commitment"
    );
    encode_response(&headers, StatusCode::OK, &entry)
}

async fn handle_get_root_log(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
) -> Result<Response> {
    let log = node.store.export_root_zone_log().await;
    encode_response(&headers, StatusCode::OK, &log)
}

async fn handle_status(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
) -> Result<Response> {
    let stats = node.store.stats(unix_now()).await;
    let status = AdvdStatus {
        provider_id: node.store.provider_id().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        advertised_server_ips: stats.advertised_server_ips,
        registered_vlans: stats.registered_vlans,
        registered_members: stats.registered_members,
        active_pop_routes: stats.active_pop_routes,
        pinned_domains: stats.pinned_domains,
        peers: stats.peers,
        require_provider_token: node.auth_policy.requires_token(),
    };
    encode_response(&headers, StatusCode::OK, &status)
}

/// Publicly readable list of VPN server IP endpoints advertised by this provider.
async fn handle_list_provider_servers(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
) -> Result<Response> {
    let servers = node.store.list_provider_servers().await;
    encode_response(&headers, StatusCode::OK, &servers)
}

/// Protected admin endpoint adding a VPN server IP address to this provider's advertisement list.
async fn handle_add_provider_server(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    node.verify_request_auth(&headers, unix_now())?;
    let server: AdvertisedVpnServer = decode_request_body(&headers, &body)?;
    info!(
        provider = node.store.provider_id(),
        ip = %server.server_ip,
        port = server.port,
        transport = ?server.transport,
        "added VPN server IP to provider advertisement list"
    );
    let updated = node.store.add_provider_server(server).await?;
    encode_response(&headers, StatusCode::OK, &updated)
}

/// Protected admin endpoint removing a VPN server IP address from this provider's advertisement list.
async fn handle_remove_provider_server(
    State(node): State<Arc<AdvdNode>>,
    Path(raw_ip): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    node.verify_request_auth(&headers, unix_now())?;
    let ip: IpAddr = raw_ip
        .parse()
        .map_err(|e| AdvdError::BadRequest(format!("invalid server IP `{raw_ip}`: {e}")))?;
    let updated = node.store.remove_provider_server_ip(ip).await?;
    encode_response(&headers, StatusCode::OK, &updated)
}

/// Publicly queryable endpoint allowing commercial applications to search `#domain` advertisements
/// across one or more VPN providers and verify all cryptographic signatures independently.
async fn handle_public_search_domain(
    State(node): State<Arc<AdvdNode>>,
    Path(raw_domain): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let prefixed = if raw_domain.starts_with('#') {
        raw_domain
    } else {
        format!("#{raw_domain}")
    };
    let domain = H2cDomain::parse_normalized(&prefixed)?;
    let now = unix_now();

    if let Some(resp) = node.store.search_domain_advertisements(&domain, now).await {
        return encode_response(&headers, StatusCode::OK, &resp);
    }

    Err(AdvdError::NotFound(format!("domain {domain}")))
}

async fn handle_list_peers(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
) -> Result<Response> {
    node.verify_request_auth(&headers, unix_now())?;
    let peers = node.store.list_peers().await;
    encode_response(&headers, StatusCode::OK, &peers)
}

async fn handle_add_peer(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    node.verify_request_auth(&headers, unix_now())?;
    let req: PeerRegistration = decode_request_body(&headers, &body)?;
    let added = node.store.add_peer(req.peer_url.clone()).await?;
    if added {
        info!(
            provider = node.store.provider_id(),
            peer = %req.peer_url,
            "registered new federated h2c-advd peer"
        );
    }
    let peers = node.store.list_peers().await;
    encode_response(&headers, StatusCode::OK, &peers)
}

async fn handle_register_vlan(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;
    let descriptor: CloudVlanDescriptor = decode_request_body(&headers, &body)?;
    let (outcome, as_path) = node
        .store
        .ingest_vlan_descriptor(descriptor.clone(), Vec::new(), now)
        .await?;

    if outcome == IngestOutcome::AcceptedNew {
        info!(
            provider = node.store.provider_id(),
            domain = %descriptor.payload.domain,
            vlan_id = %descriptor.payload.vlan_id,
            ipv4 = %descriptor.payload.ipv4_cidr,
            ipv6 = %descriptor.payload.ipv6_prefix,
            "registered CloudVlanDescriptor"
        );
        node.propagate_announcement(FederationAnnouncement {
            hop_limit: DEFAULT_FEDERATION_HOP_LIMIT,
            as_path: as_path.clone(),
            entry: FederatedEntry::VlanDescriptor(descriptor),
        });
    }

    let ack = PublishAck {
        outcome,
        provider_id: node.store.provider_id().to_string(),
        as_path,
    };
    encode_response(&headers, StatusCode::OK, &ack)
}

async fn handle_register_member(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;
    let cert: VlanMembershipCert = decode_request_body(&headers, &body)?;
    let (outcome, as_path) = node
        .store
        .ingest_membership_cert(cert.clone(), Vec::new(), now)
        .await?;

    if outcome == IngestOutcome::AcceptedNew {
        info!(
            provider = node.store.provider_id(),
            domain = %cert.payload.domain,
            member = %cert.payload.member_label,
            ipv4 = %cert.payload.assigned_ipv4,
            "registered stock VPN peer VlanMembershipCert"
        );
        node.propagate_announcement(FederationAnnouncement {
            hop_limit: DEFAULT_FEDERATION_HOP_LIMIT,
            as_path: as_path.clone(),
            entry: FederatedEntry::Membership(cert),
        });
    }

    let ack = PublishAck {
        outcome,
        provider_id: node.store.provider_id().to_string(),
        as_path,
    };
    encode_response(&headers, StatusCode::OK, &ack)
}

async fn handle_lookup_vpn_peer(
    State(node): State<Arc<AdvdNode>>,
    Path(lookup_key_hex): Path<String>,
    Query(query): Query<LookupQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;

    let decoded = hex::decode(lookup_key_hex.trim())
        .map_err(|e| AdvdError::BadRequest(format!("invalid peer lookup_key hex: {e}")))?;
    let lookup_key: [u8; 32] = decoded.try_into().map_err(|_| {
        AdvdError::BadRequest("peer lookup_key must be 32 bytes (64 hex chars)".to_string())
    })?;

    if let Some(ctx) = node.store.lookup_peer_by_key(&lookup_key, now).await {
        return encode_response(&headers, StatusCode::OK, &ctx);
    }

    if !query.local_only {
        for peer_url in node.store.list_peers().await {
            let client = node.build_peer_client(&peer_url);
            if let Ok(upstream_ctx) = client.lookup_peer_by_key_local_only(&lookup_key).await
                && node
                    .store
                    .ingest_vlan_descriptor(upstream_ctx.vlan, Vec::new(), now)
                    .await
                    .is_ok()
                && node
                    .store
                    .ingest_membership_cert(upstream_ctx.membership, Vec::new(), now)
                    .await
                    .is_ok()
            {
                for route in upstream_ctx.active_pop_routes {
                    let _ = node
                        .store
                        .ingest_pop_sra(route.sra, route.as_path, now)
                        .await;
                }
                if let Some(verified_ctx) =
                    node.store.lookup_peer_by_key(&lookup_key, now).await
                {
                    return encode_response(&headers, StatusCode::OK, &verified_ctx);
                }
            }
        }
    }

    Err(AdvdError::NotFound(format!(
        "VPN peer lookup_key {}",
        hex::encode(lookup_key)
    )))
}

async fn handle_publish_pop_route(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;
    let sra: SignedRouteAnnouncement = decode_request_body(&headers, &body)?;
    let (outcome, stored) = node.store.ingest_pop_sra(sra, Vec::new(), now).await?;

    if outcome == IngestOutcome::AcceptedNew {
        info!(
            provider = node.store.provider_id(),
            vlan_id = %stored.sra.payload.vlan_id,
            pop_id = %stored.sra.payload.pop_id,
            server_ips = stored.sra.payload.vpn_servers.len(),
            prefixes = stored.sra.payload.advertised_prefixes.len(),
            seq = stored.sra.payload.sequence,
            "accepted POP SignedRouteAnnouncement"
        );
        node.propagate_announcement(FederationAnnouncement {
            hop_limit: DEFAULT_FEDERATION_HOP_LIMIT,
            as_path: stored.as_path.clone(),
            entry: FederatedEntry::PopRoute(stored.sra),
        });
    }

    let ack = PublishAck {
        outcome,
        provider_id: node.store.provider_id().to_string(),
        as_path: stored.as_path,
    };
    encode_response(&headers, StatusCode::OK, &ack)
}

async fn handle_federation_announce(
    State(node): State<Arc<AdvdNode>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;
    let announcement: FederationAnnouncement = decode_request_body(&headers, &body)?;
    if announcement.hop_limit == 0 {
        return Err(AdvdError::HopLimitExhausted);
    }
    let next_hop_limit = announcement.hop_limit - 1;

    let (outcome, updated_as_path, forward_entry) = match announcement.entry {
        FederatedEntry::VlanDescriptor(desc) => {
            let (outcome, path) = node
                .store
                .ingest_vlan_descriptor(desc.clone(), announcement.as_path, now)
                .await?;
            (outcome, path, FederatedEntry::VlanDescriptor(desc))
        }
        FederatedEntry::Membership(cert) => {
            let (outcome, path) = node
                .store
                .ingest_membership_cert(cert.clone(), announcement.as_path, now)
                .await?;
            (outcome, path, FederatedEntry::Membership(cert))
        }
        FederatedEntry::PopRoute(sra) => {
            let (outcome, stored) = node
                .store
                .ingest_pop_sra(sra, announcement.as_path, now)
                .await?;
            (
                outcome,
                stored.as_path,
                FederatedEntry::PopRoute(stored.sra),
            )
        }
    };

    if outcome == IngestOutcome::AcceptedNew && next_hop_limit > 0 {
        node.propagate_announcement(FederationAnnouncement {
            hop_limit: next_hop_limit,
            as_path: updated_as_path.clone(),
            entry: forward_entry,
        });
    }

    let ack = PublishAck {
        outcome,
        provider_id: node.store.provider_id().to_string(),
        as_path: updated_as_path,
    };
    encode_response(&headers, StatusCode::OK, &ack)
}

async fn handle_get_by_vlan_id(
    State(node): State<Arc<AdvdNode>>,
    Path(vlan_id_hex): Path<String>,
    Query(query): Query<LookupQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;
    let vlan_id: VlanId = vlan_id_hex
        .parse()
        .map_err(|e: h2c_core::H2cError| AdvdError::BadRequest(e.to_string()))?;

    if !query.local_only && node.store.get_rib_by_vlan_id(&vlan_id, now).await.is_none() {
        for peer_url in node.store.list_peers().await {
            let client = node.build_peer_client(&peer_url);
            if let Ok(upstream_rib) = client.resolve_rib_by_vlan_id_local_only(&vlan_id).await {
                if let Some(desc) = upstream_rib.descriptor {
                    let _ = node.store.ingest_vlan_descriptor(desc, Vec::new(), now).await;
                }
                for route in upstream_rib.pop_routes {
                    let _ = node
                        .store
                        .ingest_pop_sra(route.sra, route.as_path, now)
                        .await;
                }
            }
        }
    }

    if let Some(rib) = node.store.get_rib_by_vlan_id(&vlan_id, now).await {
        return encode_response(&headers, StatusCode::OK, &rib);
    }

    Err(AdvdError::NotFound(format!("VlanId {vlan_id}")))
}

async fn handle_get_by_domain(
    State(node): State<Arc<AdvdNode>>,
    Path(raw_domain): Path<String>,
    Query(query): Query<LookupQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let now = unix_now();
    node.verify_request_auth(&headers, now)?;
    let prefixed = if raw_domain.starts_with('#') {
        raw_domain
    } else {
        format!("#{raw_domain}")
    };
    let domain = H2cDomain::parse_normalized(&prefixed)?;

    if !query.local_only && node.store.get_rib_by_domain(&domain, now).await.is_none() {
        for peer_url in node.store.list_peers().await {
            let client = node.build_peer_client(&peer_url);
            if let Ok(upstream_rib) = client.resolve_rib_by_domain_local_only(&domain).await {
                if let Some(desc) = upstream_rib.descriptor
                    && desc.payload.domain == domain
                {
                    let _ = node.store.ingest_vlan_descriptor(desc, Vec::new(), now).await;
                }
                for route in upstream_rib.pop_routes {
                    let _ = node
                        .store
                        .ingest_pop_sra(route.sra, route.as_path, now)
                        .await;
                }
            }
        }
    }

    if let Some(rib) = node.store.get_rib_by_domain(&domain, now).await {
        return encode_response(&headers, StatusCode::OK, &rib);
    }

    Err(AdvdError::NotFound(format!("domain {domain}")))
}

fn decode_request_body<T: DeserializeOwned>(headers: &HeaderMap, body: &[u8]) -> Result<T> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains(MIME_JSON));

    if is_json {
        serde_json::from_slice(body)
            .map_err(|e| AdvdError::BadRequest(format!("invalid JSON body: {e}")))
    } else {
        from_cbor_bytes(body).map_err(AdvdError::Protocol)
    }
}

fn encode_response<T: Serialize>(
    request_headers: &HeaderMap,
    status: StatusCode,
    value: &T,
) -> Result<Response> {
    let prefers_json = request_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains(MIME_JSON) && !accept.starts_with(MIME_CBOR));

    if prefers_json {
        let bytes = serde_json::to_vec(value)
            .map_err(|e| AdvdError::Storage(format!("JSON encode failed: {e}")))?;
        Ok((status, [(header::CONTENT_TYPE, MIME_JSON)], bytes).into_response())
    } else {
        let bytes = to_canonical_cbor(value)?;
        Ok((status, [(header::CONTENT_TYPE, MIME_CBOR)], bytes).into_response())
    }
}
