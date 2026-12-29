//! Native Default-Deny Feature Firewall & Opt-In Grant Enforcement (`HomeFeatureFirewall`).
//!
//! ## Default-Deny Principle for Unused Home Features
//! Every service on `h2c-homed` (`ObjectStorage`, `NfsFileMount`, `RelationalDatabase`,
//! `RdpRemoteControl`, `MailVault`, `BuddyBackup`) starts **CLOSED / BLOCKED by default**:
//! 1. **Cryptographic `OptInGrant` Gate:**
//!    - Object Storage (S3, WebDAV, NFS) requires a valid [`ObjectStorageOptInGrant`].
//!    - Isolated Relational Databases require a valid [`DatabaseOptInGrant`].
//!    - Remote Desktop (`TCP/UDP 3389`) requires a valid [`RdpOptInGrant`].
//!    - Mail Vault and Buddy Backup require explicit feature activation on the firewall.
//! 2. **Socket & HTTP Route Firewall Gate:**
//!    - Unused features reject TCP connections immediately at `accept()` before any protocol
//!      parser runs, block HTTP/H2CS endpoints with `403 Forbidden`, and omit their `_service._tcp`
//!      records from Unicast DNS-SD discovery.
//! 3. **Native Linux Kernel `nftables` Policy Generator & Cloud VLAN L3/L4 `CapabilityRule`:**
//!    - Dynamically compiles both a Linux `nftables` (`table inet h2c_home_firewall`) kernel
//!      packet-drop ruleset for 24/7 Linux PCs / OpenWrt H2C routers **and** the matching
//!      [`CapabilityRule::DefaultDenyUnusedServices`] rule enforced at VPN POPs!

use std::collections::{BTreeMap, BTreeSet};

use h2c_advd::unix_now;
use h2c_core::{
    CapabilityRule, DatabaseOptInGrant, HomeFeatureService, HybridRootPublicKey,
    ObjectStorageOptInGrant, RdpOptInGrant, StorageNamespace, TransportProto,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::{HomeError, Result};

/// Storage protocol sub-channel checked against [`ObjectStorageOptInGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageProtocolKind {
    S3,
    WebDav,
    Nfs,
}

fn default_smtp_port() -> u16 {
    9587
}

/// Port assignment map used to compile Linux `nftables` rules and Cloud VLAN L3/L4 POP firewall rules.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct FeaturePortMap {
    pub object_storage_http_port: u16,
    pub object_storage_tls_port: u16,
    pub nfs_tcp_port: u16,
    pub database_port: u16,
    pub rdp_port: u16,
    pub mail_imap_port: u16,
    #[serde(default = "default_smtp_port")]
    pub mail_smtp_port: u16,
    pub buddy_backup_port: u16,
}

impl Default for FeaturePortMap {
    fn default() -> Self {
        Self {
            object_storage_http_port: 9000,
            object_storage_tls_port: 9443,
            nfs_tcp_port: 2049,
            database_port: 9432,
            rdp_port: 3389,
            mail_imap_port: 9143,
            mail_smtp_port: 9587,
            buddy_backup_port: 9490,
        }
    }
}

/// Serializable firewall state persisted inside `control-plane.sealed.cbor`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PersistedFirewallState {
    pub storage_grants: Vec<(StorageNamespace, ObjectStorageOptInGrant)>,
    pub database_grants: BTreeMap<String, DatabaseOptInGrant>,
    pub rdp_grants: BTreeMap<String, RdpOptInGrant>,
    pub mail_enabled: bool,
    pub buddy_backup_enabled: bool,
}

/// Result of validating and/or applying the generated `nftables` ruleset to the Linux kernel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelFirewallApplyOutcome {
    pub dry_run_only: bool,
    pub syntax_checked: bool,
    pub applied_to_kernel: bool,
    pub status_message: String,
    pub ruleset: String,
}

/// Live snapshot of which home features are open vs firewall-blocked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatusSnapshot {
    pub active_features: Vec<HomeFeatureService>,
    pub blocked_unused_features: Vec<HomeFeatureService>,
    pub active_storage_grants: usize,
    pub active_database_grants: usize,
    pub active_rdp_grants: usize,
}

#[derive(Default)]
struct FirewallState {
    storage_grants: BTreeMap<StorageNamespace, ObjectStorageOptInGrant>,
    database_grants: BTreeMap<String, DatabaseOptInGrant>,
    rdp_grants: BTreeMap<String, RdpOptInGrant>,
    mail_enabled: bool,
    buddy_backup_enabled: bool,
}

/// Native default-deny feature firewall governing sockets, API routes, DNS-SD, and kernel/POP rules.
pub struct HomeFeatureFirewall {
    home_root_pk: HybridRootPublicKey,
    ports: FeaturePortMap,
    state: RwLock<FirewallState>,
}

impl HomeFeatureFirewall {
    /// Construct a new firewall with **every feature disabled (100% default-deny)**.
    #[must_use]
    pub fn new_default_deny(home_root_pk: HybridRootPublicKey, ports: FeaturePortMap) -> Self {
        Self {
            home_root_pk,
            ports,
            state: RwLock::new(FirewallState::default()),
        }
    }

    /// Verify (`Ed448 + ML-DSA-87`) and install an [`ObjectStorageOptInGrant`], opening the
    /// firewall for the specified namespace (`MemberPrivate` or `FamilyGlobal`), collections, and protocols.
    pub async fn install_object_storage_opt_in(
        &self,
        grant: ObjectStorageOptInGrant,
    ) -> Result<()> {
        let now = unix_now();
        grant.verify(&self.home_root_pk, 1, now)?;
        self.state
            .write()
            .await
            .storage_grants
            .insert(grant.payload.namespace.clone(), grant);
        Ok(())
    }

    /// Immediately revoke Object Storage opt-in for `namespace` and close its firewall allowance.
    pub async fn revoke_object_storage_opt_in(&self, namespace: &StorageNamespace) -> bool {
        self.state
            .write()
            .await
            .storage_grants
            .remove(namespace)
            .is_some()
    }

    /// Enforce default-deny firewall & [`ObjectStorageOptInGrant`] check before serving S3, WebDAV, or NFS!
    pub async fn enforce_object_storage_opt_in(
        &self,
        namespace: &StorageNamespace,
        collection: &str,
        protocol: StorageProtocolKind,
    ) -> Result<()> {
        let now = unix_now();
        let guard = self.state.read().await;
        let Some(grant) = guard.storage_grants.get(namespace) else {
            return Err(HomeError::Forbidden(
                "firewall default-deny: Object Storage is disabled for this namespace (no ObjectStorageOptInGrant installed)".to_string(),
            ));
        };
        if now >= grant.payload.expires_at_unix {
            return Err(HomeError::Forbidden(
                "firewall default-deny: ObjectStorageOptInGrant has expired".to_string(),
            ));
        }
        let proto_ok = match protocol {
            StorageProtocolKind::S3 => grant.payload.enable_s3,
            StorageProtocolKind::WebDav => grant.payload.enable_webdav,
            StorageProtocolKind::Nfs => grant.payload.enable_nfs,
        };
        if !proto_ok {
            return Err(HomeError::Forbidden(format!(
                "firewall default-deny: protocol {protocol:?} is not enabled in ObjectStorageOptInGrant"
            )));
        }
        if !collection.is_empty()
            && !grant
                .payload
                .enabled_collections
                .iter()
                .any(|c| c == "*" || c == collection)
        {
            return Err(HomeError::Forbidden(format!(
                "firewall default-deny: collection `{collection}` is not enabled in ObjectStorageOptInGrant"
            )));
        }
        Ok(())
    }

    /// Verify (`Ed448 + ML-DSA-87`) and install a [`DatabaseOptInGrant`], opening the firewall
    /// for a specific isolated database (`member:<id>:<db>`, `family:<db>`, or `corp:<owner>:<db>`).
    pub async fn install_database_opt_in(&self, grant: DatabaseOptInGrant) -> Result<()> {
        let now = unix_now();
        grant.verify(&self.home_root_pk, 1, now)?;
        self.state
            .write()
            .await
            .database_grants
            .insert(grant.payload.db_scope.clone(), grant);
        Ok(())
    }

    /// Immediately revoke a [`DatabaseOptInGrant`] for `db_scope`, shutting firewall access to that DB.
    pub async fn revoke_database_opt_in(&self, db_scope: &str) -> bool {
        self.state
            .write()
            .await
            .database_grants
            .remove(db_scope)
            .is_some()
    }

    /// Enforce default-deny firewall & [`DatabaseOptInGrant`] check before touching SQLite!
    pub async fn enforce_database_opt_in(
        &self,
        db_scope: &str,
        is_schema_migration: bool,
        uses_encrypted_vault_fields: bool,
    ) -> Result<()> {
        let now = unix_now();
        let guard = self.state.read().await;
        let Some(grant) = guard.database_grants.get(db_scope) else {
            return Err(HomeError::Forbidden(format!(
                "firewall default-deny: isolated database `{db_scope}` is disabled (no DatabaseOptInGrant installed)"
            )));
        };
        if now >= grant.payload.expires_at_unix {
            return Err(HomeError::Forbidden(
                "firewall default-deny: DatabaseOptInGrant has expired".to_string(),
            ));
        }
        if is_schema_migration && !grant.payload.allow_schema_migration {
            return Err(HomeError::Forbidden(
                "firewall default-deny: DatabaseOptInGrant forbids schema migrations on this database"
                    .to_string(),
            ));
        }
        if uses_encrypted_vault_fields && !grant.payload.allow_encrypted_vault_fields {
            return Err(HomeError::Forbidden(
                "firewall default-deny: DatabaseOptInGrant does not enable encrypted vault fields"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Record or update an active [`RdpOptInGrant`] in the firewall state table.
    pub async fn register_rdp_opt_in(&self, grant: RdpOptInGrant) -> Result<()> {
        let now = unix_now();
        grant.owner_cert.verify(&self.home_root_pk, 1, now)?;
        self.state
            .write()
            .await
            .rdp_grants
            .insert(grant.payload.device_id.clone(), grant);
        Ok(())
    }

    /// Remove an [`RdpOptInGrant`] from the firewall state table when revoked.
    pub async fn unregister_rdp_opt_in(&self, device_id: &str) {
        self.state.write().await.rdp_grants.remove(device_id);
    }

    /// Explicitly toggle the Mail Vault (`mail.home.arpa`) feature firewall gate.
    pub async fn set_mail_vault_enabled(&self, enabled: bool) {
        self.state.write().await.mail_enabled = enabled;
    }

    /// Explicitly toggle the Buddy Backup (`buddy.home.arpa`) feature firewall gate.
    pub async fn set_buddy_backup_enabled(&self, enabled: bool) {
        self.state.write().await.buddy_backup_enabled = enabled;
    }

    /// Check whether a [`HomeFeatureService`] currently has at least one active non-expired opt-in
    /// (used by TCP `accept()` socket gates, HTTP route gates, and Unicast DNS-SD!).
    pub async fn is_feature_open(&self, feature: HomeFeatureService) -> bool {
        let now = unix_now();
        let guard = self.state.read().await;
        Self::feature_open_in_state(&guard, feature, now)
    }

    fn feature_open_in_state(
        state: &FirewallState,
        feature: HomeFeatureService,
        now: u64,
    ) -> bool {
        match feature {
            HomeFeatureService::ObjectStorage => state
                .storage_grants
                .values()
                .any(|g| now < g.payload.expires_at_unix && (g.payload.enable_s3 || g.payload.enable_webdav)),
            HomeFeatureService::NfsFileMount => state
                .storage_grants
                .values()
                .any(|g| now < g.payload.expires_at_unix && g.payload.enable_nfs),
            HomeFeatureService::RelationalDatabase => state
                .database_grants
                .values()
                .any(|g| now < g.payload.expires_at_unix),
            HomeFeatureService::RdpRemoteControl => state
                .rdp_grants
                .values()
                .any(|g| now < g.payload.expires_at_unix),
            HomeFeatureService::MailVault => state.mail_enabled,
            HomeFeatureService::BuddyBackup => state.buddy_backup_enabled,
        }
    }

    /// Compute a live [`FirewallStatusSnapshot`] listing open vs firewall-blocked unused features.
    pub async fn status_snapshot(&self) -> FirewallStatusSnapshot {
        let now = unix_now();
        let guard = self.state.read().await;
        let all = [
            HomeFeatureService::ObjectStorage,
            HomeFeatureService::NfsFileMount,
            HomeFeatureService::RelationalDatabase,
            HomeFeatureService::RdpRemoteControl,
            HomeFeatureService::MailVault,
            HomeFeatureService::BuddyBackup,
        ];
        let mut active_features = Vec::new();
        let mut blocked_unused_features = Vec::new();
        for f in all {
            if Self::feature_open_in_state(&guard, f, now) {
                active_features.push(f);
            } else {
                blocked_unused_features.push(f);
            }
        }
        FirewallStatusSnapshot {
            active_features,
            blocked_unused_features,
            active_storage_grants: guard
                .storage_grants
                .values()
                .filter(|g| now < g.payload.expires_at_unix)
                .count(),
            active_database_grants: guard
                .database_grants
                .values()
                .filter(|g| now < g.payload.expires_at_unix)
                .count(),
            active_rdp_grants: guard
                .rdp_grants
                .values()
                .filter(|g| now < g.payload.expires_at_unix)
                .count(),
        }
    }

    /// Compile the Cloud VLAN L3/L4 [`CapabilityRule::DefaultDenyUnusedServices`] rule to push to
    /// VPN POPs (`h2c-popd`) so packets targeting unused home features are dropped right at the VPN POP!
    pub async fn compile_cloud_vlan_capability_rule(&self) -> CapabilityRule {
        let now = unix_now();
        let guard = self.state.read().await;
        let mut enabled = BTreeSet::new();

        if Self::feature_open_in_state(&guard, HomeFeatureService::ObjectStorage, now) {
            enabled.insert((0u8, self.ports.object_storage_http_port));
            enabled.insert((0u8, self.ports.object_storage_tls_port));
        }
        if Self::feature_open_in_state(&guard, HomeFeatureService::NfsFileMount, now) {
            enabled.insert((0u8, self.ports.nfs_tcp_port));
        }
        if Self::feature_open_in_state(&guard, HomeFeatureService::RelationalDatabase, now) {
            enabled.insert((0u8, self.ports.database_port));
        }
        if Self::feature_open_in_state(&guard, HomeFeatureService::RdpRemoteControl, now) {
            enabled.insert((0u8, self.ports.rdp_port));
            enabled.insert((1u8, self.ports.rdp_port)); // TCP + UDP 3389
        }
        if Self::feature_open_in_state(&guard, HomeFeatureService::MailVault, now) {
            enabled.insert((0u8, self.ports.mail_imap_port));
            enabled.insert((0u8, self.ports.mail_smtp_port));
        }
        if Self::feature_open_in_state(&guard, HomeFeatureService::BuddyBackup, now) {
            enabled.insert((0u8, self.ports.buddy_backup_port));
        }

        let enabled_service_ports = enabled
            .into_iter()
            .map(|(kind, port)| {
                let proto = if kind == 0 {
                    TransportProto::Tcp
                } else {
                    TransportProto::Udp
                };
                (proto, port)
            })
            .collect();

        CapabilityRule::DefaultDenyUnusedServices {
            enabled_service_ports,
        }
    }

    /// Render a native Linux kernel `nftables` ruleset (`table inet h2c_home_firewall`) for a
    /// 24/7 Linux PC or OpenWrt H2C router, dropping traffic to every unused feature port in kernel space.
    pub async fn render_linux_nftables_ruleset(&self, dns_port: u16) -> String {
        let snap = self.status_snapshot().await;
        let mut tcp_allowed = vec![dns_port];
        let mut udp_allowed = vec![dns_port];

        for feat in &snap.active_features {
            match feat {
                HomeFeatureService::ObjectStorage => {
                    tcp_allowed.push(self.ports.object_storage_http_port);
                    tcp_allowed.push(self.ports.object_storage_tls_port);
                }
                HomeFeatureService::NfsFileMount => tcp_allowed.push(self.ports.nfs_tcp_port),
                HomeFeatureService::RelationalDatabase => {
                    tcp_allowed.push(self.ports.database_port);
                }
                HomeFeatureService::RdpRemoteControl => {
                    tcp_allowed.push(self.ports.rdp_port);
                    udp_allowed.push(self.ports.rdp_port);
                }
                HomeFeatureService::MailVault => {
                    tcp_allowed.push(self.ports.mail_imap_port);
                    tcp_allowed.push(self.ports.mail_smtp_port);
                }
                HomeFeatureService::BuddyBackup => tcp_allowed.push(self.ports.buddy_backup_port),
            }
        }
        tcp_allowed.sort_unstable();
        tcp_allowed.dedup();
        udp_allowed.sort_unstable();
        udp_allowed.dedup();

        let tcp_list = tcp_allowed
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let udp_list = udp_allowed
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");

        format!(
            "# Auto-generated by h2c-homed Native Feature Firewall (default-deny unused features)\n\
             table inet h2c_home_firewall {{\n\
             \tchain input {{\n\
             \t\ttype filter hook input priority 0; policy drop;\n\
             \t\tct state established,related accept\n\
             \t\tiifname \"lo\" accept\n\
             \t\ttcp dport {{ {tcp_list} }} accept\n\
             \t\tudp dport {{ {udp_list} }} accept\n\
             \t\t# Unused H2C features ({:?}) are natively dropped in kernel netfilter\n\
             \t\tcounter drop\n\
             \t}}\n\
             }}\n",
            snap.blocked_unused_features
        )
    }

    /// Export active `OptInGrant` tokens and feature toggles for sealed persistence.
    pub async fn export_persisted_state(&self) -> PersistedFirewallState {
        let guard = self.state.read().await;
        PersistedFirewallState {
            storage_grants: guard
                .storage_grants
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            database_grants: guard.database_grants.clone(),
            rdp_grants: guard.rdp_grants.clone(),
            mail_enabled: guard.mail_enabled,
            buddy_backup_enabled: guard.buddy_backup_enabled,
        }
    }

    /// Restore `OptInGrant` tokens and feature toggles from sealed persistence.
    pub async fn import_persisted_state(&self, state: PersistedFirewallState) {
        let mut guard = self.state.write().await;
        guard.storage_grants = state.storage_grants.into_iter().collect();
        guard.database_grants = state.database_grants;
        guard.rdp_grants = state.rdp_grants;
        guard.mail_enabled = state.mail_enabled;
        guard.buddy_backup_enabled = state.buddy_backup_enabled;
    }

    /// Validate (`nft -c -f -`) and optionally apply (`nft -f -`) the compiled default-deny
    /// `nftables` ruleset directly into the Linux kernel netfilter subsystem (`CAP_NET_ADMIN`).
    pub async fn apply_linux_nftables(
        &self,
        dns_port: u16,
        panel_port: Option<u16>,
        dry_run_only: bool,
    ) -> KernelFirewallApplyOutcome {
        use std::process::Stdio;
        use tokio::io::AsyncWriteExt;

        let mut base_ruleset = self.render_linux_nftables_ruleset(dns_port).await;
        if let Some(pport) = panel_port {
            base_ruleset = base_ruleset.replace(
                &format!("tcp dport {{ {dns_port}"),
                &format!("tcp dport {{ {dns_port}, {pport}"),
            );
        }
        // Idempotent atomic table replacement script for Linux nftables:
        let atomic_script = format!(
            "table inet h2c_home_firewall\ndelete table inet h2c_home_firewall\n{base_ruleset}"
        );

        let mut check_cmd = tokio::process::Command::new("nft");
        check_cmd
            .args(["-c", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let syntax_checked = match check_cmd.spawn() {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(atomic_script.as_bytes()).await;
                }
                match child.wait_with_output().await {
                    Ok(out) if out.status.success() => true,
                    Ok(out) => {
                        let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        if dry_run_only {
                            return KernelFirewallApplyOutcome {
                                dry_run_only: true,
                                syntax_checked: false,
                                applied_to_kernel: false,
                                status_message: format!("nft -c check reported: {err_msg}"),
                                ruleset: atomic_script,
                            };
                        }
                        false
                    }
                    Err(e) => {
                        return KernelFirewallApplyOutcome {
                            dry_run_only,
                            syntax_checked: false,
                            applied_to_kernel: false,
                            status_message: format!("nft check wait failed: {e}"),
                            ruleset: atomic_script,
                        };
                    }
                }
            }
            Err(e) => {
                return KernelFirewallApplyOutcome {
                    dry_run_only,
                    syntax_checked: false,
                    applied_to_kernel: false,
                    status_message: format!("nft binary unavailable ({e}); rendered ruleset ready"),
                    ruleset: atomic_script,
                };
            }
        };

        if dry_run_only {
            return KernelFirewallApplyOutcome {
                dry_run_only: true,
                syntax_checked,
                applied_to_kernel: false,
                status_message: "nft -c syntax check passed (dry-run mode)".to_string(),
                ruleset: atomic_script,
            };
        }

        let mut apply_cmd = tokio::process::Command::new("nft");
        apply_cmd
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        match apply_cmd.spawn() {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(atomic_script.as_bytes()).await;
                }
                match child.wait_with_output().await {
                    Ok(out) if out.status.success() => KernelFirewallApplyOutcome {
                        dry_run_only: false,
                        syntax_checked: true,
                        applied_to_kernel: true,
                        status_message:
                            "applied `table inet h2c_home_firewall` to Linux kernel netfilter"
                                .to_string(),
                        ruleset: atomic_script,
                    },
                    Ok(out) => {
                        let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        KernelFirewallApplyOutcome {
                            dry_run_only: false,
                            syntax_checked,
                            applied_to_kernel: false,
                            status_message: format!(
                                "kernel nft apply requires CAP_NET_ADMIN/root: {err_msg}"
                            ),
                            ruleset: atomic_script,
                        }
                    }
                    Err(e) => KernelFirewallApplyOutcome {
                        dry_run_only: false,
                        syntax_checked,
                        applied_to_kernel: false,
                        status_message: format!("nft apply wait failed: {e}"),
                        ruleset: atomic_script,
                    },
                }
            }
            Err(e) => KernelFirewallApplyOutcome {
                dry_run_only: false,
                syntax_checked,
                applied_to_kernel: false,
                status_message: format!("nft spawn failed: {e}"),
                ruleset: atomic_script,
            },
        }
    }
}
