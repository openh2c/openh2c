//! Concurrent Cloud VLAN registry, provider VPN server IP advertisement list, native VPN peer
//! authentication index, multi-POP BGP-like Routing Information Base (RIB), TOFU `#domain` pinning,
//! and atomic CBOR state snapshotting.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use h2c_core::{
    AdvertisedVpnServer, CloudVlanDescriptor, DelegatedProviderNs, H2cDomain, RootLogEntry,
    RootZoneClaim, RootZoneLog, SignedRouteAnnouncement, VlanId, VlanMembershipCert,
    VpnPeerIdentity,
    cbor::{from_cbor_bytes, to_canonical_cbor},
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::{
    error::{AdvdError, Result},
    types::{
        AuthenticatedPeerContext, CloudVlanRib, DomainSearchResponse, FederatedPopRoute,
        IngestOutcome,
    },
};

/// Return the current UNIX epoch timestamp in seconds.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Operational parameters for [`RouteStore`].
#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub provider_id: String,
    pub max_ttl_secs: u64,
    pub clock_skew_secs: u64,
    pub min_epoch: u64,
    pub state_file: Option<PathBuf>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            provider_id: "as64512.adv-local".to_string(),
            max_ttl_secs: 7200,
            clock_skew_secs: 60,
            min_epoch: 0,
            state_file: None,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedSnapshot {
    #[serde(default)]
    root_zone_log: RootZoneLog,
    provider_servers: Vec<AdvertisedVpnServer>,
    vlans: Vec<CloudVlanDescriptor>,
    memberships: Vec<VlanMembershipCert>,
    pop_routes: Vec<FederatedPopRoute>,
    domain_pins: Vec<(H2cDomain, VlanId)>,
    peers: Vec<String>,
}

#[derive(Default)]
struct RouteState {
    /// Global H2C Root Zone Transparency Log (`#*` -> post-quantum RootPublicKey + NS delegations).
    root_zone_log: RootZoneLog,
    /// VPN Server IP endpoints configured in this provider's advertisement list.
    provider_servers: Vec<AdvertisedVpnServer>,
    /// Registered Cloud VLAN descriptors keyed by `VlanId`.
    vlans_by_id: HashMap<VlanId, CloudVlanDescriptor>,
    /// Native VPN peer authentication index: `VpnPeerIdentity::lookup_key()` -> `VlanMembershipCert`.
    members_by_peer_key: HashMap<[u8; 32], VlanMembershipCert>,
    /// Multi-POP Cloud VLAN RIB: `VlanId` -> (`pop_id` -> `FederatedPopRoute`).
    routes_by_vlan_and_pop: HashMap<VlanId, HashMap<String, FederatedPopRoute>>,
    /// TOFU anti-hijack `#domain` ownership table (`#my-home` -> `VlanId`).
    domain_pins: HashMap<H2cDomain, VlanId>,
    /// Federated `h2c-advd` peer base URLs.
    peers: Vec<String>,
}

/// Thread-safe H2C Cloud VLAN, provider server-IP roster, & multi-POP route directory.
pub struct RouteStore {
    config: StoreConfig,
    state: RwLock<RouteState>,
}

/// Telemetry counters snapshot.
pub struct StoreStats {
    pub advertised_server_ips: usize,
    pub registered_vlans: usize,
    pub registered_members: usize,
    pub active_pop_routes: usize,
    pub pinned_domains: usize,
    pub peers: Vec<String>,
}

impl RouteStore {
    /// Open or create a [`RouteStore`], restoring any persisted CBOR snapshot on disk.
    pub async fn open(config: StoreConfig, initial_peers: Vec<String>) -> Result<Self> {
        let store = Self {
            config,
            state: RwLock::new(RouteState::default()),
        };

        if let Some(path) = &store.config.state_file
            && tokio::fs::try_exists(path).await.unwrap_or(false)
        {
            store.load_snapshot(path).await?;
        }

        for peer in initial_peers {
            store.add_peer(peer).await?;
        }

        Ok(store)
    }

    /// Return this server's `provider_id`.
    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.config.provider_id
    }

    /// Add or update a VPN server IP endpoint in this provider's advertisement list.
    pub async fn add_provider_server(
        &self,
        server: AdvertisedVpnServer,
    ) -> Result<Vec<AdvertisedVpnServer>> {
        server.validate()?;
        let out = {
            let mut guard = self.state.write().await;
            guard.provider_servers.retain(|s| {
                !(s.server_ip == server.server_ip
                    && s.port == server.port
                    && s.transport == server.transport)
            });
            guard.provider_servers.push(server);
            guard.provider_servers.sort();
            guard.provider_servers.clone()
        };
        self.persist_if_configured().await?;
        Ok(out)
    }

    /// Remove all entries for `server_ip` from this provider's advertisement list.
    pub async fn remove_provider_server_ip(
        &self,
        server_ip: IpAddr,
    ) -> Result<Vec<AdvertisedVpnServer>> {
        let out = {
            let mut guard = self.state.write().await;
            guard
                .provider_servers
                .retain(|s| s.server_ip != server_ip);
            guard.provider_servers.clone()
        };
        self.persist_if_configured().await?;
        Ok(out)
    }

    /// Return this provider's configured VPN server IP advertisement list.
    pub async fn list_provider_servers(&self) -> Vec<AdvertisedVpnServer> {
        self.state.read().await.provider_servers.clone()
    }

    /// Commit a privacy-preserving blinded [`RootZoneClaim`] (`DomainCommitment` -> 121B RootPublicKey + encrypted `NS`)
    /// into this server's H2C Root Zone Transparency Log without storing any cleartext `#domain`.
    pub async fn submit_root_zone_claim(
        &self,
        claim: RootZoneClaim,
        now_unix: u64,
    ) -> Result<RootLogEntry> {
        let verify_now = self.skew_adjusted_now(
            claim.payload.issued_at_unix,
            claim.payload.expires_at_unix,
            now_unix,
        );
        let entry = {
            let mut guard = self.state.write().await;
            guard.root_zone_log.append_claim(claim, verify_now)?
        };
        self.persist_if_configured().await?;
        Ok(entry)
    }

    /// Look up and decrypt in volatile memory an active [`RootZoneClaim`] and its [`DelegatedProviderNs`]
    /// list for `domain` in the H2C Root Zone.
    pub async fn lookup_root_zone_claim(
        &self,
        domain: &H2cDomain,
        now_unix: u64,
    ) -> Option<(RootZoneClaim, Vec<DelegatedProviderNs>)> {
        let guard = self.state.read().await;
        let claim = guard.root_zone_log.lookup(domain)?;
        if now_unix >= claim.payload.expires_at_unix {
            return None;
        }
        let delegated_ns = claim.decrypt_delegated_ns(domain).ok()?;
        Some((claim.clone(), delegated_ns))
    }

    /// Export a clone of the full verifiable [`RootZoneLog`] (containing only blinded commitments).
    pub async fn export_root_zone_log(&self) -> RootZoneLog {
        self.state.read().await.root_zone_log.clone()
    }

    /// Register a federated peer base URL (normalized without trailing slash).
    pub async fn add_peer(&self, peer_url: String) -> Result<bool> {
        let normalized = normalize_peer_url(&peer_url)?;
        let mut guard = self.state.write().await;
        if guard.peers.contains(&normalized) {
            return Ok(false);
        }
        guard.peers.push(normalized);
        drop(guard);
        self.persist_if_configured().await?;
        Ok(true)
    }

    /// List configured federated `h2c-advd` peer URLs.
    pub async fn list_peers(&self) -> Vec<String> {
        self.state.read().await.peers.clone()
    }

    /// Collect live telemetry counts.
    pub async fn stats(&self, now_unix: u64) -> StoreStats {
        let guard = self.state.read().await;
        let registered_vlans = guard
            .vlans_by_id
            .values()
            .filter(|v| now_unix < v.payload.expires_at_unix)
            .count();
        let registered_members = guard
            .members_by_peer_key
            .values()
            .filter(|m| now_unix < m.payload.expires_at_unix)
            .count();
        let active_pop_routes = guard
            .routes_by_vlan_and_pop
            .values()
            .flat_map(|by_pop| by_pop.values())
            .filter(|r| now_unix < r.sra.payload.expires_at_unix && !r.sra.is_withdrawal())
            .count();
        StoreStats {
            advertised_server_ips: guard.provider_servers.len(),
            registered_vlans,
            registered_members,
            active_pop_routes,
            pinned_domains: guard.domain_pins.len(),
            peers: guard.peers.clone(),
        }
    }

    /// Verify (`Ed448 + SLH-DSA-SHAKE-256f`) and store an account's [`CloudVlanDescriptor`],
    /// pinning `#domain -> VlanId` against hijacking.
    pub async fn ingest_vlan_descriptor(
        &self,
        descriptor: CloudVlanDescriptor,
        incoming_as_path: Vec<String>,
        now_unix: u64,
    ) -> Result<(IngestOutcome, Vec<String>)> {
        if incoming_as_path.iter().any(|p| p == &self.config.provider_id) {
            return Err(AdvdError::FederationLoop(self.config.provider_id.clone()));
        }
        let verify_now = self.skew_adjusted_now(
            descriptor.payload.issued_at_unix,
            descriptor.payload.expires_at_unix,
            now_unix,
        );
        descriptor.verify(self.config.min_epoch, verify_now)?;

        let mut as_path = incoming_as_path;
        as_path.push(self.config.provider_id.clone());

        {
            let mut guard = self.state.write().await;
            if let Some(existing) = guard.vlans_by_id.get(&descriptor.payload.vlan_id) {
                if existing == &descriptor {
                    return Ok((IngestOutcome::DuplicateIgnored, as_path));
                }
                if descriptor.payload.epoch < existing.payload.epoch {
                    return Err(AdvdError::Protocol(h2c_core::H2cError::RevokedEpoch {
                        token_epoch: descriptor.payload.epoch,
                        min_accepted_epoch: existing.payload.epoch,
                    }));
                }
            }

            let domain = descriptor.payload.domain.clone();
            let vlan_id = descriptor.payload.vlan_id;
            if let Some(pinned_owner) = guard.domain_pins.get(&domain) {
                if pinned_owner != &vlan_id {
                    return Err(AdvdError::DomainHijackRejected {
                        domain: domain.to_string(),
                        owner_vlan_id: pinned_owner.to_string(),
                    });
                }
            } else {
                guard.domain_pins.insert(domain, vlan_id);
            }

            guard.vlans_by_id.insert(vlan_id, descriptor);
        }

        self.persist_if_configured().await?;
        Ok((IngestOutcome::AcceptedNew, as_path))
    }

    /// Verify (`Ed448 + SLH-DSA-SHAKE-256f`) and index an unmodified VPN peer's [`VlanMembershipCert`].
    pub async fn ingest_membership_cert(
        &self,
        cert: VlanMembershipCert,
        incoming_as_path: Vec<String>,
        now_unix: u64,
    ) -> Result<(IngestOutcome, Vec<String>)> {
        if incoming_as_path.iter().any(|p| p == &self.config.provider_id) {
            return Err(AdvdError::FederationLoop(self.config.provider_id.clone()));
        }

        let root_pk = {
            let guard = self.state.read().await;
            let vlan = guard.vlans_by_id.get(&cert.payload.vlan_id).ok_or_else(|| {
                AdvdError::NotFound(format!(
                    "CloudVlanDescriptor {} must be registered before its members",
                    cert.payload.vlan_id
                ))
            })?;
            vlan.payload.root_public_key.clone()
        };

        let verify_now = self.skew_adjusted_now(
            cert.payload.issued_at_unix,
            cert.payload.expires_at_unix,
            now_unix,
        );
        cert.verify(&root_pk, self.config.min_epoch, verify_now)?;

        let peer_key = cert.payload.peer_identity.lookup_key();
        let mut as_path = incoming_as_path;
        as_path.push(self.config.provider_id.clone());

        {
            let mut guard = self.state.write().await;
            if let Some(existing) = guard.members_by_peer_key.get(&peer_key)
                && existing == &cert
            {
                return Ok((IngestOutcome::DuplicateIgnored, as_path));
            }
            guard.members_by_peer_key.insert(peer_key, cert);
        }

        self.persist_if_configured().await?;
        Ok((IngestOutcome::AcceptedNew, as_path))
    }

    /// Authenticate a connecting stock WireGuard, IPsec, or OpenVPN peer by its `lookup_key`.
    pub async fn lookup_peer_by_key(
        &self,
        peer_lookup_key: &[u8; 32],
        now_unix: u64,
    ) -> Option<AuthenticatedPeerContext> {
        let guard = self.state.read().await;
        let membership = guard.members_by_peer_key.get(peer_lookup_key)?;
        if now_unix >= membership.payload.expires_at_unix {
            return None;
        }
        let vlan = guard.vlans_by_id.get(&membership.payload.vlan_id)?;
        if now_unix >= vlan.payload.expires_at_unix {
            return None;
        }
        let active_pop_routes =
            Self::collect_active_pop_routes(&guard, &membership.payload.vlan_id, now_unix);
        Some(AuthenticatedPeerContext {
            vlan: vlan.clone(),
            membership: membership.clone(),
            active_pop_routes,
        })
    }

    /// Convenience helper looking up a connecting stock peer directly by [`VpnPeerIdentity`].
    pub async fn authenticate_vpn_peer(
        &self,
        peer: &VpnPeerIdentity,
        now_unix: u64,
    ) -> Option<AuthenticatedPeerContext> {
        self.lookup_peer_by_key(&peer.lookup_key(), now_unix).await
    }

    /// Cryptographically verify and store a per-POP [`SignedRouteAnnouncement`] into `#my-home`'s RIB.
    pub async fn ingest_pop_sra(
        &self,
        sra: SignedRouteAnnouncement,
        incoming_as_path: Vec<String>,
        now_unix: u64,
    ) -> Result<(IngestOutcome, FederatedPopRoute)> {
        if incoming_as_path.iter().any(|p| p == &self.config.provider_id) {
            return Err(AdvdError::FederationLoop(self.config.provider_id.clone()));
        }

        if sra.payload.expires_at_unix <= now_unix {
            return Err(AdvdError::Protocol(h2c_core::H2cError::Expired {
                now: now_unix,
                expires_at: sra.payload.expires_at_unix,
            }));
        }
        let ttl_secs = sra.payload.expires_at_unix - now_unix;
        if ttl_secs > self.config.max_ttl_secs {
            return Err(AdvdError::TtlTooLong {
                ttl_secs,
                max_ttl_secs: self.config.max_ttl_secs,
            });
        }

        let verify_now = self.skew_adjusted_now(
            sra.payload.issued_at_unix,
            sra.payload.expires_at_unix,
            now_unix,
        );

        let existing_seq = {
            let guard = self.state.read().await;
            if let Some(by_pop) = guard.routes_by_vlan_and_pop.get(&sra.payload.vlan_id)
                && let Some(existing) = by_pop.get(&sra.payload.pop_id)
            {
                if existing.sra.payload.sequence == sra.payload.sequence && existing.sra == sra {
                    return Ok((IngestOutcome::DuplicateIgnored, existing.clone()));
                }
                Some(existing.sra.payload.sequence)
            } else {
                None
            }
        };

        sra.verify(None, self.config.min_epoch, existing_seq, verify_now)?;

        let mut as_path = incoming_as_path;
        let origin_provider_id = as_path
            .first()
            .cloned()
            .unwrap_or_else(|| self.config.provider_id.clone());
        as_path.push(self.config.provider_id.clone());

        let vlan_id = sra.payload.vlan_id;
        let pop_id = sra.payload.pop_id.clone();
        let domain = sra.payload.domain.clone();

        let route = FederatedPopRoute {
            sra,
            origin_provider_id,
            as_path,
            received_at_unix: now_unix,
        };

        {
            let mut guard = self.state.write().await;

            if let Some(by_pop) = guard.routes_by_vlan_and_pop.get(&vlan_id)
                && let Some(existing) = by_pop.get(&pop_id)
            {
                if existing.sra.payload.sequence == route.sra.payload.sequence
                    && existing.sra == route.sra
                {
                    return Ok((IngestOutcome::DuplicateIgnored, existing.clone()));
                }
                if route.sra.payload.sequence <= existing.sra.payload.sequence {
                    return Err(AdvdError::Protocol(
                        h2c_core::H2cError::StaleRouteSequence {
                            received: route.sra.payload.sequence,
                            last_seen: existing.sra.payload.sequence,
                        },
                    ));
                }
            }

            if let Some(pinned_owner) = guard.domain_pins.get(&domain) {
                if pinned_owner != &vlan_id {
                    return Err(AdvdError::DomainHijackRejected {
                        domain: domain.to_string(),
                        owner_vlan_id: pinned_owner.to_string(),
                    });
                }
            } else {
                guard.domain_pins.insert(domain, vlan_id);
            }

            guard
                .routes_by_vlan_and_pop
                .entry(vlan_id)
                .or_default()
                .insert(pop_id, route.clone());
        }

        self.persist_if_configured().await?;
        Ok((IngestOutcome::AcceptedNew, route))
    }

    /// Resolve the complete multi-POP [`CloudVlanRib`] by [`VlanId`].
    pub async fn get_rib_by_vlan_id(&self, vlan_id: &VlanId, now_unix: u64) -> Option<CloudVlanRib> {
        let guard = self.state.read().await;
        let descriptor = guard
            .vlans_by_id
            .get(vlan_id)
            .filter(|v| now_unix < v.payload.expires_at_unix)
            .cloned();
        let pop_routes = Self::collect_active_pop_routes(&guard, vlan_id, now_unix);
        if descriptor.is_none() && pop_routes.is_empty() {
            return None;
        }
        Some(CloudVlanRib {
            vlan_id: *vlan_id,
            descriptor,
            provider_servers: guard.provider_servers.clone(),
            pop_routes,
        })
    }

    /// Resolve the complete multi-POP [`CloudVlanRib`] by [`H2cDomain`] (e.g. `#my-home`).
    pub async fn get_rib_by_domain(
        &self,
        domain: &H2cDomain,
        now_unix: u64,
    ) -> Option<CloudVlanRib> {
        let vlan_id = {
            let guard = self.state.read().await;
            *guard.domain_pins.get(domain)?
        };
        self.get_rib_by_vlan_id(&vlan_id, now_unix).await
    }

    /// Build a public [`DomainSearchResponse`] for commercial applications searching `#domain`
    /// on this provider.
    pub async fn search_domain_advertisements(
        &self,
        domain: &H2cDomain,
        now_unix: u64,
    ) -> Option<DomainSearchResponse> {
        let rib = self.get_rib_by_domain(domain, now_unix).await?;
        Some(DomainSearchResponse {
            domain: domain.clone(),
            vlan_id: rib.vlan_id,
            provider_id: self.config.provider_id.clone(),
            descriptor: rib.descriptor,
            provider_servers: rib.provider_servers,
            pop_routes: rib.pop_routes,
        })
    }

    /// Purge expired POP routes while retaining TOFU `#domain` ownership pins.
    pub async fn reap_expired(&self, now_unix: u64) -> Result<usize> {
        let purged_routes = {
            let mut guard = self.state.write().await;
            let mut purged = 0usize;
            for by_pop in guard.routes_by_vlan_and_pop.values_mut() {
                let before = by_pop.len();
                by_pop.retain(|_, r| now_unix < r.sra.payload.expires_at_unix);
                purged += before - by_pop.len();
            }
            guard.routes_by_vlan_and_pop.retain(|_, m| !m.is_empty());
            purged
        };

        if purged_routes > 0 {
            self.persist_if_configured().await?;
        }
        Ok(purged_routes)
    }

    /// Force an atomic CBOR snapshot write if `state_file` is configured.
    pub async fn persist_if_configured(&self) -> Result<()> {
        let Some(path) = &self.config.state_file else {
            return Ok(());
        };
        let snapshot_bytes = {
            let guard = self.state.read().await;
            let snap = PersistedSnapshot {
                root_zone_log: guard.root_zone_log.clone(),
                provider_servers: guard.provider_servers.clone(),
                vlans: guard.vlans_by_id.values().cloned().collect(),
                memberships: guard.members_by_peer_key.values().cloned().collect(),
                pop_routes: guard
                    .routes_by_vlan_and_pop
                    .values()
                    .flat_map(|m| m.values().cloned())
                    .collect(),
                domain_pins: guard
                    .domain_pins
                    .iter()
                    .map(|(k, v)| (k.clone(), *v))
                    .collect(),
                peers: guard.peers.clone(),
            };
            to_canonical_cbor(&snap)?
        };

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| AdvdError::Storage(format!("mkdir {}: {e}", parent.display())))?;
        }

        let tmp_path = path.with_extension("cbor.tmp");
        tokio::fs::write(&tmp_path, &snapshot_bytes)
            .await
            .map_err(|e| AdvdError::Storage(format!("write {}: {e}", tmp_path.display())))?;
        tokio::fs::rename(&tmp_path, path)
            .await
            .map_err(|e| AdvdError::Storage(format!("rename {}: {e}", path.display())))?;
        Ok(())
    }

    async fn load_snapshot(&self, path: &PathBuf) -> Result<()> {
        let raw = tokio::fs::read(path)
            .await
            .map_err(|e| AdvdError::Storage(format!("read {}: {e}", path.display())))?;
        let snap: PersistedSnapshot = from_cbor_bytes(&raw)?;
        let now = unix_now();

        let mut guard = self.state.write().await;
        guard.root_zone_log = snap.root_zone_log;
        guard.provider_servers = snap.provider_servers;
        for (domain, vlan_id) in snap.domain_pins {
            guard.domain_pins.insert(domain, vlan_id);
        }
        for vlan in snap.vlans {
            if now < vlan.payload.expires_at_unix {
                guard.vlans_by_id.insert(vlan.payload.vlan_id, vlan);
            }
        }
        for cert in snap.memberships {
            if now < cert.payload.expires_at_unix {
                guard
                    .members_by_peer_key
                    .insert(cert.payload.peer_identity.lookup_key(), cert);
            }
        }
        for route in snap.pop_routes {
            if now < route.sra.payload.expires_at_unix {
                guard
                    .routes_by_vlan_and_pop
                    .entry(route.sra.payload.vlan_id)
                    .or_default()
                    .insert(route.sra.payload.pop_id.clone(), route);
            }
        }
        for peer in snap.peers {
            if !guard.peers.contains(&peer) {
                guard.peers.push(peer);
            }
        }
        Ok(())
    }

    fn collect_active_pop_routes(
        state: &RouteState,
        vlan_id: &VlanId,
        now_unix: u64,
    ) -> Vec<FederatedPopRoute> {
        let Some(by_pop) = state.routes_by_vlan_and_pop.get(vlan_id) else {
            return Vec::new();
        };
        let mut routes: Vec<FederatedPopRoute> = by_pop
            .values()
            .filter(|r| now_unix < r.sra.payload.expires_at_unix && !r.sra.is_withdrawal())
            .cloned()
            .collect();
        routes.sort_by(|a, b| a.sra.payload.pop_id.cmp(&b.sra.payload.pop_id));
        routes
    }

    fn skew_adjusted_now(&self, issued_at_unix: u64, expires_at_unix: u64, now_unix: u64) -> u64 {
        if issued_at_unix > now_unix
            && issued_at_unix <= now_unix.saturating_add(self.config.clock_skew_secs)
            && issued_at_unix < expires_at_unix
        {
            issued_at_unix
        } else {
            now_unix
        }
    }
}

/// Normalize a peer base URL (`http://host:port` or `https://host:port`) with no trailing `/`.
pub fn normalize_peer_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(AdvdError::BadRequest(format!(
            "peer URL `{raw}` must start with http:// or https://"
        )));
    }
    Ok(trimmed.to_string())
}
