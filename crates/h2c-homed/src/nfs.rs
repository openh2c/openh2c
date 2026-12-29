//! Plain-IP ONC-RPC / RFC 1813 NFSv3 + MOUNTv3 Server (`nfs.home.arpa:2049`).
//!
//! - **Zero TLS Overhead (VPN-Encrypted Remotely):** Runs directly over raw TCP (`192.168.1.x:2049`
//!   at `1–10 Gbps` on the home LAN, and `10.x.y.1:2049` / `[fdxx::1]:2049` encrypted end-to-end by
//!   the VPN tunnel + H2C Cloud VLAN when away from home).
//! - **Native Default-Deny Firewall Socket Gate:** Rejects TCP connections immediately at `accept()`
//!   whenever [`HomeFeatureService::NfsFileMount`] is unused/closed on [`HomeFeatureFirewall`], and
//!   verifies [`StorageProtocolKind::Nfs`] opt-in grants per namespace!
//! - **Family-Member UID Isolation + Global `family` Namespace + USB Extension Spanning:**
//!   Maps standard RPC `AUTH_SYS` (`AUTH_UNIX`) `uid` values to enrolled family members (`1001..`):
//!   `ryan` (`uid=1001`) can read/write `/family/...` and `/users/ryan/...` (across both the primary
//!   drive and attached `StorageExtension` USB drives!), while touching `/users/alice/...` or
//!   `/users/leo/...` returns `NFS3ERR_ACCES (13)`!

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use h2c_core::{FamilyRole, HomeFeatureService, StorageNamespace};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};

use crate::{
    accounts::HouseholdDirectory,
    error::{HomeError, Result},
    firewall::{HomeFeatureFirewall, StorageProtocolKind},
    storage::{DEFAULT_COLLECTIONS, UnifiedHomeStorage},
};

/// ONC-RPC Program & Version constants (RFC 5531 / RFC 1813).
pub const MOUNT_PROGRAM: u32 = 100_005;
pub const MOUNT_V3: u32 = 3;
pub const NFS_PROGRAM: u32 = 100_003;
pub const NFS_V3: u32 = 3;

/// Standard NFSv3 status codes (RFC 1813 §2.6).
pub const NFS3_OK: u32 = 0;
pub const NFS3ERR_NOENT: u32 = 2;
pub const NFS3ERR_IO: u32 = 5;
pub const NFS3ERR_ACCES: u32 = 13;
pub const NFS3ERR_NOTDIR: u32 = 20;
pub const NFS3ERR_ISDIR: u32 = 21;
pub const NFS3ERR_INVAL: u32 = 22;
pub const NFS3ERR_BADHANDLE: u32 = 10_001;

const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
enum VirtualNfsNode {
    Root,                                      // `/` -> `family`, `users`
    FamilyRoot,                                // `/family` -> collections
    UsersRoot,                                 // `/users` -> member dirs
    MemberRoot(String),                        // `/users/<member>` -> collections
    CollectionDir(StorageNamespace, String),   // `/<ns>/<collection>`
    SubDir(StorageNamespace, String, String),  // `/<ns>/<collection>/<rel_dir>`
    FileObj(StorageNamespace, String, String), // `/<ns>/<collection>/<rel_key>`
}

/// Stateful handle table mapping 32-byte opaque NFSv3 filehandles to [`VirtualNfsNode`]s.
pub struct PlainIpNfsServer {
    accounts: Arc<HouseholdDirectory>,
    firewall: Arc<HomeFeatureFirewall>,
    storage: Arc<UnifiedHomeStorage>,
    handles_by_id: RwLock<BTreeMap<u64, VirtualNfsNode>>,
    ids_by_path: RwLock<BTreeMap<String, u64>>,
    next_id: RwLock<u64>,
}

impl PlainIpNfsServer {
    /// Create a new plain-IP NFSv3 + MOUNTv3 server sharing `UnifiedHomeStorage` (primary + USB drives).
    pub async fn new(
        accounts: Arc<HouseholdDirectory>,
        firewall: Arc<HomeFeatureFirewall>,
        storage: Arc<UnifiedHomeStorage>,
    ) -> Arc<Self> {
        let srv = Arc::new(Self {
            accounts,
            firewall,
            storage,
            handles_by_id: RwLock::new(BTreeMap::new()),
            ids_by_path: RwLock::new(BTreeMap::new()),
            next_id: RwLock::new(2),
        });
        srv.handles_by_id
            .write()
            .await
            .insert(1, VirtualNfsNode::Root);
        srv.ids_by_path
            .write()
            .await
            .insert("/".to_string(), 1);
        srv
    }

    /// Bind TCP port (`2049` in production, ephemeral port in tests) serving ONC-RPC MOUNTv3 + NFSv3.
    pub async fn spawn_tcp_listener(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let srv = Arc::clone(self);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                // Native firewall socket gate: drop TCP 2049 immediately when NFS feature is unused!
                if !srv
                    .firewall
                    .is_feature_open(HomeFeatureService::NfsFileMount)
                    .await
                {
                    let _ = stream.shutdown().await;
                    continue;
                }
                let s = Arc::clone(&srv);
                tokio::spawn(async move {
                    let _ = s.serve_rpc_stream(stream).await;
                });
            }
        });
        Ok((local_addr, handle))
    }

    async fn serve_rpc_stream(&self, mut stream: TcpStream) -> std::io::Result<()> {
        while let Ok(call_msg) = read_rpc_record(&mut stream).await {
            let reply = self.dispatch_rpc_call(&call_msg).await;
            write_rpc_record(&mut stream, &reply).await?;
        }
        Ok(())
    }

    async fn dispatch_rpc_call(&self, pkt: &[u8]) -> Vec<u8> {
        let mut r = XdrReader::new(pkt);
        let Some(xid) = r.read_u32() else {
            return Vec::new();
        };
        let Some(msg_type) = r.read_u32() else {
            return Vec::new();
        };
        if msg_type != 0 {
            return build_rpc_garbage_args_reply(xid);
        }
        let _rpc_vers = r.read_u32();
        let prog = r.read_u32().unwrap_or(0);
        let vers = r.read_u32().unwrap_or(0);
        let proc_num = r.read_u32().unwrap_or(0);

        // Parse RPC credential (`AUTH_SYS` = 1 -> extract POSIX `uid`)
        let cred_flavor = r.read_u32().unwrap_or(0);
        let cred_bytes = r.read_opaque().unwrap_or_default();
        let _verf_flavor = r.read_u32();
        let _verf_bytes = r.read_opaque();

        let caller_uid = if cred_flavor == 1 {
            parse_auth_sys_uid(&cred_bytes)
        } else {
            None
        };

        let mut out = build_rpc_accepted_header(xid);

        if prog == MOUNT_PROGRAM && vers == MOUNT_V3 {
            match proc_num {
                0 => {} // MOUNTPROC3_NULL
                1 => {
                    // MOUNTPROC3_MNT(dirpath)
                    let dirpath = r.read_string().unwrap_or_else(|| "/".to_string());
                    if !self
                        .firewall
                        .is_feature_open(HomeFeatureService::NfsFileMount)
                        .await
                    {
                        xdr_push_u32(&mut out, NFS3ERR_ACCES);
                    } else if let Some(fh_id) = self.resolve_mount_path(&dirpath).await {
                        xdr_push_u32(&mut out, 0); // MNT3_OK
                        xdr_push_opaque(&mut out, &encode_fh(fh_id));
                        xdr_push_u32(&mut out, 1); // 1 auth flavor: AUTH_SYS (1)
                        xdr_push_u32(&mut out, 1);
                    } else {
                        xdr_push_u32(&mut out, NFS3ERR_NOENT);
                    }
                }
                _ => {}
            }
            return out;
        }

        if prog == NFS_PROGRAM && vers == NFS_V3 {
            match proc_num {
                0 => {} // NFSPROC3_NULL
                1 => {
                    // NFSPROC3_GETATTR(fh)
                    let fh_id = r.read_opaque().and_then(|b| decode_fh(&b)).unwrap_or(0);
                    match self.handles_by_id.read().await.get(&fh_id).cloned() {
                        Some(node) => {
                            if let Err(code) = self.check_nfs_node_access(caller_uid, &node, false).await {
                                xdr_push_u32(&mut out, code);
                            } else {
                                let (is_dir, size) = self.node_kind_and_size(&node).await;
                                xdr_push_u32(&mut out, NFS3_OK);
                                encode_fattr3(&mut out, is_dir, size, fh_id, caller_uid.unwrap_or(0));
                            }
                        }
                        None => xdr_push_u32(&mut out, NFS3ERR_BADHANDLE),
                    }
                }
                3 => {
                    // NFSPROC3_LOOKUP(dir_fh, name)
                    let dir_id = r.read_opaque().and_then(|b| decode_fh(&b)).unwrap_or(0);
                    let name = r.read_string().unwrap_or_default();
                    self.handle_nfs_lookup(caller_uid, dir_id, &name, &mut out)
                        .await;
                }
                6 => {
                    // NFSPROC3_READ(file_fh, offset, count)
                    let fh_id = r.read_opaque().and_then(|b| decode_fh(&b)).unwrap_or(0);
                    let offset = r.read_u64().unwrap_or(0) as usize;
                    let count = r.read_u32().unwrap_or(65536) as usize;
                    self.handle_nfs_read(caller_uid, fh_id, offset, count, &mut out)
                        .await;
                }
                7 => {
                    // NFSPROC3_WRITE(file_fh, offset, count, stable, data)
                    let fh_id = r.read_opaque().and_then(|b| decode_fh(&b)).unwrap_or(0);
                    let offset = r.read_u64().unwrap_or(0) as usize;
                    let _count = r.read_u32().unwrap_or(0);
                    let stable = r.read_u32().unwrap_or(2);
                    let data = r.read_opaque().unwrap_or_default();
                    self.handle_nfs_write(caller_uid, fh_id, offset, stable, &data, &mut out)
                        .await;
                }
                8 => {
                    // NFSPROC3_CREATE(dir_fh, name, ...)
                    let dir_id = r.read_opaque().and_then(|b| decode_fh(&b)).unwrap_or(0);
                    let name = r.read_string().unwrap_or_default();
                    self.handle_nfs_create(caller_uid, dir_id, &name, &mut out)
                        .await;
                }
                16 => {
                    // NFSPROC3_READDIR(dir_fh, cookie, cookieverf, count)
                    let dir_id = r.read_opaque().and_then(|b| decode_fh(&b)).unwrap_or(0);
                    self.handle_nfs_readdir(caller_uid, dir_id, &mut out).await;
                }
                _ => {
                    xdr_push_u32(&mut out, NFS3ERR_INVAL);
                }
            }
            return out;
        }

        build_rpc_garbage_args_reply(xid)
    }

    async fn resolve_mount_path(&self, raw_path: &str) -> Option<u64> {
        let trimmed = raw_path.trim().trim_matches('/');
        if trimmed.is_empty() {
            return Some(1);
        }
        if trimmed == "family" {
            return Some(self.intern_node("/family", VirtualNfsNode::FamilyRoot).await);
        }
        if let Some(col) = trimmed.strip_prefix("family/") {
            if DEFAULT_COLLECTIONS.contains(&col) {
                return Some(
                    self.intern_node(
                        &format!("/family/{col}"),
                        VirtualNfsNode::CollectionDir(
                            StorageNamespace::FamilyGlobal,
                            col.to_string(),
                        ),
                    )
                    .await,
                );
            }
        }
        if let Some(rest) = trimmed.strip_prefix("users/") {
            if !rest.contains('/') {
                return Some(
                    self.intern_node(
                        &format!("/users/{rest}"),
                        VirtualNfsNode::MemberRoot(rest.to_string()),
                    )
                    .await,
                );
            }
        }
        None
    }

    async fn handle_nfs_lookup(
        &self,
        caller_uid: Option<u32>,
        dir_id: u64,
        name: &str,
        out: &mut Vec<u8>,
    ) {
        if name.is_empty() || name.contains('/') || name == ".." {
            xdr_push_u32(out, NFS3ERR_INVAL);
            return;
        }
        let Some(parent) = self.handles_by_id.read().await.get(&dir_id).cloned() else {
            xdr_push_u32(out, NFS3ERR_BADHANDLE);
            return;
        };
        if let Err(code) = self.check_nfs_node_access(caller_uid, &parent, false).await {
            xdr_push_u32(out, code);
            return;
        }

        let resolved: Option<(String, VirtualNfsNode)> = match parent {
            VirtualNfsNode::Root => match name {
                "family" => Some(("/family".to_string(), VirtualNfsNode::FamilyRoot)),
                "users" => Some(("/users".to_string(), VirtualNfsNode::UsersRoot)),
                _ => None,
            },
            VirtualNfsNode::FamilyRoot => DEFAULT_COLLECTIONS.contains(&name).then(|| {
                (
                    format!("/family/{name}"),
                    VirtualNfsNode::CollectionDir(StorageNamespace::FamilyGlobal, name.to_string()),
                )
            }),
            VirtualNfsNode::UsersRoot => {
                if self.accounts.get_member(name).await.is_some() {
                    Some((
                        format!("/users/{name}"),
                        VirtualNfsNode::MemberRoot(name.to_string()),
                    ))
                } else {
                    None
                }
            }
            VirtualNfsNode::MemberRoot(m) => DEFAULT_COLLECTIONS.contains(&name).then(|| {
                (
                    format!("/users/{m}/{name}"),
                    VirtualNfsNode::CollectionDir(
                        StorageNamespace::MemberPrivate(m),
                        name.to_string(),
                    ),
                )
            }),
            VirtualNfsNode::CollectionDir(ns, col) => {
                self.lookup_in_collection(&ns, &col, "", name).await
            }
            VirtualNfsNode::SubDir(ns, col, prefix) => {
                self.lookup_in_collection(&ns, &col, &prefix, name).await
            }
            VirtualNfsNode::FileObj(..) => {
                xdr_push_u32(out, NFS3ERR_NOTDIR);
                return;
            }
        };

        let Some((vpath, child_node)) = resolved else {
            xdr_push_u32(out, NFS3ERR_NOENT);
            xdr_push_u32(out, 0); // post_op_attr absent
            return;
        };

        if let Err(code) = self
            .check_nfs_node_access(caller_uid, &child_node, false)
            .await
        {
            xdr_push_u32(out, code);
            xdr_push_u32(out, 0);
            return;
        }

        let (is_dir, size) = self.node_kind_and_size(&child_node).await;
        let child_id = self.intern_node(&vpath, child_node).await;
        xdr_push_u32(out, NFS3_OK);
        xdr_push_opaque(out, &encode_fh(child_id));
        xdr_push_u32(out, 1); // obj_attributes present
        encode_fattr3(out, is_dir, size, child_id, caller_uid.unwrap_or(0));
        xdr_push_u32(out, 0); // dir_attributes absent
    }

    async fn lookup_in_collection(
        &self,
        ns: &StorageNamespace,
        col: &str,
        prefix: &str,
        name: &str,
    ) -> Option<(String, VirtualNfsNode)> {
        let candidate_key = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let ns_prefix = match ns {
            StorageNamespace::FamilyGlobal => format!("/family/{col}"),
            StorageNamespace::MemberPrivate(m) => format!("/users/{m}/{col}"),
        };

        if self
            .storage
            .get_object_unchecked(ns, col, &candidate_key)
            .await
            .is_ok()
        {
            return Some((
                format!("{ns_prefix}/{candidate_key}"),
                VirtualNfsNode::FileObj(ns.clone(), col.to_string(), candidate_key),
            ));
        }

        let sub_prefix = format!("{candidate_key}/");
        if let Ok(list) = self
            .storage
            .list_objects_unchecked(ns, col, &sub_prefix)
            .await
            && !list.is_empty()
        {
            return Some((
                format!("{ns_prefix}/{candidate_key}"),
                VirtualNfsNode::SubDir(ns.clone(), col.to_string(), candidate_key),
            ));
        }
        None
    }

    async fn handle_nfs_read(
        &self,
        caller_uid: Option<u32>,
        fh_id: u64,
        offset: usize,
        count: usize,
        out: &mut Vec<u8>,
    ) {
        let Some(node) = self.handles_by_id.read().await.get(&fh_id).cloned() else {
            xdr_push_u32(out, NFS3ERR_BADHANDLE);
            xdr_push_u32(out, 0);
            return;
        };
        if let Err(code) = self.check_nfs_node_access(caller_uid, &node, false).await {
            xdr_push_u32(out, code);
            xdr_push_u32(out, 0);
            return;
        }
        let VirtualNfsNode::FileObj(ns, col, key) = node else {
            xdr_push_u32(out, NFS3ERR_ISDIR);
            xdr_push_u32(out, 0);
            return;
        };
        let Ok((_, bytes)) = self.storage.get_object_unchecked(&ns, &col, &key).await else {
            xdr_push_u32(out, NFS3ERR_NOENT);
            xdr_push_u32(out, 0);
            return;
        };

        let slice = if offset >= bytes.len() {
            &[][..]
        } else {
            let end = offset.saturating_add(count).min(bytes.len());
            &bytes[offset..end]
        };
        let eof = u32::from(offset.saturating_add(slice.len()) >= bytes.len());

        xdr_push_u32(out, NFS3_OK);
        xdr_push_u32(out, 1);
        encode_fattr3(
            out,
            false,
            bytes.len() as u64,
            fh_id,
            caller_uid.unwrap_or(0),
        );
        xdr_push_u32(out, slice.len() as u32);
        xdr_push_u32(out, eof);
        xdr_push_opaque(out, slice);
    }

    async fn handle_nfs_create(
        &self,
        caller_uid: Option<u32>,
        dir_id: u64,
        name: &str,
        out: &mut Vec<u8>,
    ) {
        let Some(parent) = self.handles_by_id.read().await.get(&dir_id).cloned() else {
            xdr_push_u32(out, NFS3ERR_BADHANDLE);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        };
        if let Err(code) = self.check_nfs_node_access(caller_uid, &parent, true).await {
            xdr_push_u32(out, code);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        }
        let (ns, col, key) = match parent {
            VirtualNfsNode::CollectionDir(ns, col) => (ns, col, name.to_string()),
            VirtualNfsNode::SubDir(ns, col, pfx) => (ns, col, format!("{pfx}/{name}")),
            _ => {
                xdr_push_u32(out, NFS3ERR_ACCES);
                xdr_push_u32(out, 0);
                xdr_push_u32(out, 0);
                return;
            }
        };

        if self
            .storage
            .put_object_unchecked(ns.clone(), &col, &key, &[], None)
            .await
            .is_err()
        {
            xdr_push_u32(out, NFS3ERR_IO);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        }

        let ns_prefix = match &ns {
            StorageNamespace::FamilyGlobal => format!("/family/{col}"),
            StorageNamespace::MemberPrivate(m) => format!("/users/{m}/{col}"),
        };
        let fh_id = self
            .intern_node(
                &format!("{ns_prefix}/{key}"),
                VirtualNfsNode::FileObj(ns, col, key),
            )
            .await;

        xdr_push_u32(out, NFS3_OK);
        xdr_push_u32(out, 1); // post_op_fh3 present
        xdr_push_opaque(out, &encode_fh(fh_id));
        xdr_push_u32(out, 1); // post_op_attr present
        encode_fattr3(out, false, 0, fh_id, caller_uid.unwrap_or(0));
        xdr_push_u32(out, 0); // wcc_data before
        xdr_push_u32(out, 0); // wcc_data after
    }

    async fn handle_nfs_write(
        &self,
        caller_uid: Option<u32>,
        fh_id: u64,
        offset: usize,
        stable: u32,
        data: &[u8],
        out: &mut Vec<u8>,
    ) {
        let Some(node) = self.handles_by_id.read().await.get(&fh_id).cloned() else {
            xdr_push_u32(out, NFS3ERR_BADHANDLE);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        };
        if let Err(code) = self.check_nfs_node_access(caller_uid, &node, true).await {
            xdr_push_u32(out, code);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        }
        let VirtualNfsNode::FileObj(ns, col, key) = node else {
            xdr_push_u32(out, NFS3ERR_ISDIR);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        };

        let mut buf = self
            .storage
            .get_object_unchecked(&ns, &col, &key)
            .await
            .map_or_else(|_| Vec::new(), |(_, b)| b);
        let needed_len = offset.saturating_add(data.len());
        if buf.len() < needed_len {
            buf.resize(needed_len, 0);
        }
        buf[offset..needed_len].copy_from_slice(data);

        if self
            .storage
            .put_object_unchecked(ns, &col, &key, &buf, None)
            .await
            .is_err()
        {
            xdr_push_u32(out, NFS3ERR_IO);
            xdr_push_u32(out, 0);
            xdr_push_u32(out, 0);
            return;
        }

        xdr_push_u32(out, NFS3_OK);
        xdr_push_u32(out, 0); // wcc before
        xdr_push_u32(out, 1); // wcc after
        encode_fattr3(out, false, buf.len() as u64, fh_id, caller_uid.unwrap_or(0));
        xdr_push_u32(out, data.len() as u32);
        xdr_push_u32(out, stable);
        out.extend_from_slice(&[0u8; 8]); // writeverf3
    }

    async fn handle_nfs_readdir(
        &self,
        caller_uid: Option<u32>,
        dir_id: u64,
        out: &mut Vec<u8>,
    ) {
        let Some(node) = self.handles_by_id.read().await.get(&dir_id).cloned() else {
            xdr_push_u32(out, NFS3ERR_BADHANDLE);
            xdr_push_u32(out, 0);
            return;
        };
        if let Err(code) = self.check_nfs_node_access(caller_uid, &node, false).await {
            xdr_push_u32(out, code);
            xdr_push_u32(out, 0);
            return;
        }

        let entries: Vec<String> = match node {
            VirtualNfsNode::Root => vec!["family".to_string(), "users".to_string()],
            VirtualNfsNode::FamilyRoot | VirtualNfsNode::MemberRoot(_) => DEFAULT_COLLECTIONS
                .iter()
                .map(|c| (*c).to_string())
                .collect(),
            VirtualNfsNode::UsersRoot => {
                // Only show the caller's own private home directory!
                if let Some(uid) = caller_uid
                    && let Some(m) = self.accounts.get_member_by_uid(uid).await
                {
                    vec![m.member_id]
                } else {
                    Vec::new()
                }
            }
            VirtualNfsNode::CollectionDir(ns, col) => self
                .storage
                .list_objects_unchecked(&ns, &col, "")
                .await
                .unwrap_or_default()
                .into_iter()
                .filter_map(|m| m.key.split('/').next().map(ToString::to_string))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect(),
            VirtualNfsNode::SubDir(ns, col, pfx) => {
                let with_slash = format!("{pfx}/");
                self.storage
                    .list_objects_unchecked(&ns, &col, &with_slash)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|m| {
                        m.key
                            .strip_prefix(&with_slash)
                            .and_then(|rest| rest.split('/').next())
                            .map(ToString::to_string)
                    })
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect()
            }
            VirtualNfsNode::FileObj(..) => {
                xdr_push_u32(out, NFS3ERR_NOTDIR);
                xdr_push_u32(out, 0);
                return;
            }
        };

        xdr_push_u32(out, NFS3_OK);
        xdr_push_u32(out, 1);
        encode_fattr3(out, true, 4096, dir_id, caller_uid.unwrap_or(0));
        out.extend_from_slice(&[0u8; 8]); // cookieverf3
        for (idx, ename) in entries.iter().enumerate() {
            xdr_push_u32(out, 1); // value_follows = TRUE
            xdr_push_u64(out, (idx + 100) as u64); // fileid
            xdr_push_string(out, ename);
            xdr_push_u64(out, (idx + 1) as u64); // cookie
        }
        xdr_push_u32(out, 0); // value_follows = FALSE
        xdr_push_u32(out, 1); // eof = TRUE
    }

    async fn check_nfs_node_access(
        &self,
        caller_uid: Option<u32>,
        node: &VirtualNfsNode,
        is_write: bool,
    ) -> std::result::Result<(), u32> {
        let Some(uid) = caller_uid else {
            return Err(NFS3ERR_ACCES);
        };
        let Some(caller) = self.accounts.get_member_by_uid(uid).await else {
            return Err(NFS3ERR_ACCES);
        };

        let check_ns_col = |ns: &StorageNamespace, col: &str| {
            ns.check_member_access(&caller.member_id, caller.role, col, is_write)
                .map_err(|_| NFS3ERR_ACCES)
        };

        match node {
            VirtualNfsNode::Root | VirtualNfsNode::UsersRoot => Ok(()),
            VirtualNfsNode::FamilyRoot => {
                if is_write && caller.role == FamilyRole::Guest {
                    return Err(NFS3ERR_ACCES);
                }
                self.firewall
                    .enforce_object_storage_opt_in(
                        &StorageNamespace::FamilyGlobal,
                        "",
                        StorageProtocolKind::Nfs,
                    )
                    .await
                    .map_err(|_| NFS3ERR_ACCES)
            }
            VirtualNfsNode::MemberRoot(owner) => {
                if owner != &caller.member_id {
                    return Err(NFS3ERR_ACCES);
                }
                self.firewall
                    .enforce_object_storage_opt_in(
                        &StorageNamespace::MemberPrivate(owner.clone()),
                        "",
                        StorageProtocolKind::Nfs,
                    )
                    .await
                    .map_err(|_| NFS3ERR_ACCES)
            }
            VirtualNfsNode::CollectionDir(ns, col)
            | VirtualNfsNode::SubDir(ns, col, _)
            | VirtualNfsNode::FileObj(ns, col, _) => {
                check_ns_col(ns, col)?;
                self.firewall
                    .enforce_object_storage_opt_in(ns, col, StorageProtocolKind::Nfs)
                    .await
                    .map_err(|_| NFS3ERR_ACCES)
            }
        }
    }

    async fn node_kind_and_size(&self, node: &VirtualNfsNode) -> (bool, u64) {
        match node {
            VirtualNfsNode::FileObj(ns, col, key) => {
                let sz = self
                    .storage
                    .get_object_unchecked(ns, col, key)
                    .await
                    .map_or(0, |(m, _)| m.size_bytes);
                (false, sz)
            }
            _ => (true, 4096),
        }
    }

    async fn intern_node(&self, vpath: &str, node: VirtualNfsNode) -> u64 {
        if let Some(&id) = self.ids_by_path.read().await.get(vpath) {
            return id;
        }
        let mut id_g = self.next_id.write().await;
        let id = *id_g;
        *id_g += 1;
        drop(id_g);
        self.handles_by_id.write().await.insert(id, node);
        self.ids_by_path
            .write()
            .await
            .insert(vpath.to_string(), id);
        id
    }
}

// ============================================================================
// Lightweight Plain-IP NFSv3 TCP Client (for diagnostics & integration tests)
// ============================================================================

/// Minimal RFC 5531 / RFC 1813 NFSv3 over TCP client speaking `AUTH_SYS` (`uid`).
pub struct NfsV3TcpClient {
    stream: TcpStream,
    next_xid: u32,
    uid: u32,
}

impl NfsV3TcpClient {
    /// Connect over plain TCP (`127.0.0.1:<port>` or `nfs.home.arpa:2049`) with `AUTH_SYS` `uid`.
    pub async fn connect(addr: SocketAddr, uid: u32) -> Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Self {
            stream,
            next_xid: 1,
            uid,
        })
    }

    /// Call `MOUNTPROC3_MNT(dirpath)` and return the root 32-byte NFSv3 filehandle.
    pub async fn mount(&mut self, dirpath: &str) -> Result<Vec<u8>> {
        let mut args = Vec::new();
        xdr_push_string(&mut args, dirpath);
        let resp = self.rpc_call(MOUNT_PROGRAM, MOUNT_V3, 1, &args).await?;
        let mut r = XdrReader::new(&resp);
        let status = r.read_u32().unwrap_or(NFS3ERR_IO);
        if status != 0 {
            return Err(HomeError::Forbidden(format!("MOUNTv3 failed: status={status}")));
        }
        r.read_opaque()
            .ok_or_else(|| HomeError::Io("truncated MOUNTv3 filehandle".to_string()))
    }

    /// Call `NFSPROC3_LOOKUP(dir_fh, name)` returning `(nfs_status, Option<child_fh>)`.
    pub async fn lookup(&mut self, dir_fh: &[u8], name: &str) -> Result<(u32, Option<Vec<u8>>)> {
        let mut args = Vec::new();
        xdr_push_opaque(&mut args, dir_fh);
        xdr_push_string(&mut args, name);
        let resp = self.rpc_call(NFS_PROGRAM, NFS_V3, 3, &args).await?;
        let mut r = XdrReader::new(&resp);
        let status = r.read_u32().unwrap_or(NFS3ERR_IO);
        if status != NFS3_OK {
            return Ok((status, None));
        }
        Ok((NFS3_OK, r.read_opaque()))
    }

    /// Call `NFSPROC3_READ(file_fh, offset, count)` returning the file bytes.
    pub async fn read_file(&mut self, file_fh: &[u8], offset: u64, count: u32) -> Result<Vec<u8>> {
        let mut args = Vec::new();
        xdr_push_opaque(&mut args, file_fh);
        xdr_push_u64(&mut args, offset);
        xdr_push_u32(&mut args, count);
        let resp = self.rpc_call(NFS_PROGRAM, NFS_V3, 6, &args).await?;
        let mut r = XdrReader::new(&resp);
        let status = r.read_u32().unwrap_or(NFS3ERR_IO);
        if status != NFS3_OK {
            return Err(HomeError::Forbidden(format!("NFSv3 READ status={status}")));
        }
        let has_attr = r.read_u32().unwrap_or(0);
        if has_attr == 1 {
            r.skip(84); // fattr3 = 84 bytes
        }
        let _count = r.read_u32();
        let _eof = r.read_u32();
        r.read_opaque()
            .ok_or_else(|| HomeError::Io("truncated NFSv3 READ data".to_string()))
    }

    /// Call `NFSPROC3_CREATE` + `NFSPROC3_WRITE` to write a file over plain-IP NFSv3.
    pub async fn create_and_write(
        &mut self,
        dir_fh: &[u8],
        name: &str,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut cargs = Vec::new();
        xdr_push_opaque(&mut cargs, dir_fh);
        xdr_push_string(&mut cargs, name);
        xdr_push_u32(&mut cargs, 0); // UNCHECKED
        for _ in 0..6 {
            xdr_push_u32(&mut cargs, 0); // sattr3 empty
        }
        let cresp = self.rpc_call(NFS_PROGRAM, NFS_V3, 8, &cargs).await?;
        let mut cr = XdrReader::new(&cresp);
        let cstatus = cr.read_u32().unwrap_or(NFS3ERR_IO);
        if cstatus != NFS3_OK {
            return Err(HomeError::Forbidden(format!(
                "NFSv3 CREATE failed: status={cstatus}"
            )));
        }
        let _fh_present = cr.read_u32();
        let fh = cr
            .read_opaque()
            .ok_or_else(|| HomeError::Io("missing created NFSv3 fh".to_string()))?;

        let mut wargs = Vec::new();
        xdr_push_opaque(&mut wargs, &fh);
        xdr_push_u64(&mut wargs, 0);
        xdr_push_u32(&mut wargs, data.len() as u32);
        xdr_push_u32(&mut wargs, 2); // FILE_SYNC
        xdr_push_opaque(&mut wargs, data);
        let wresp = self.rpc_call(NFS_PROGRAM, NFS_V3, 7, &wargs).await?;
        let mut wr = XdrReader::new(&wresp);
        let wstatus = wr.read_u32().unwrap_or(NFS3ERR_IO);
        if wstatus != NFS3_OK {
            return Err(HomeError::Forbidden(format!(
                "NFSv3 WRITE failed: status={wstatus}"
            )));
        }
        Ok(fh)
    }

    async fn rpc_call(&mut self, prog: u32, vers: u32, proc_num: u32, args: &[u8]) -> Result<Vec<u8>> {
        let xid = self.next_xid;
        self.next_xid += 1;

        let mut auth_sys = Vec::new();
        xdr_push_u32(&mut auth_sys, 0); // stamp
        xdr_push_string(&mut auth_sys, "h2c-client");
        xdr_push_u32(&mut auth_sys, self.uid);
        xdr_push_u32(&mut auth_sys, self.uid);
        xdr_push_u32(&mut auth_sys, 0); // gids len

        let mut pkt = Vec::with_capacity(64 + args.len());
        xdr_push_u32(&mut pkt, xid);
        xdr_push_u32(&mut pkt, 0); // CALL
        xdr_push_u32(&mut pkt, 2); // RPC version 2
        xdr_push_u32(&mut pkt, prog);
        xdr_push_u32(&mut pkt, vers);
        xdr_push_u32(&mut pkt, proc_num);
        xdr_push_u32(&mut pkt, 1); // AUTH_SYS
        xdr_push_opaque(&mut pkt, &auth_sys);
        xdr_push_u32(&mut pkt, 0); // AUTH_NONE verifier
        xdr_push_opaque(&mut pkt, &[]);
        pkt.extend_from_slice(args);

        write_rpc_record(&mut self.stream, &pkt).await?;
        let reply = read_rpc_record(&mut self.stream).await?;
        if reply.len() < 24 {
            return Err(HomeError::Io("short ONC-RPC reply".to_string()));
        }
        Ok(reply[24..].to_vec())
    }
}

// ============================================================================
// ONC-RPC TCP Record Marking & XDR Codec Helpers
// ============================================================================

async fn read_rpc_record(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut assembled = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        let word = u32::from_be_bytes(hdr);
        let is_last = (word & 0x8000_0000) != 0;
        let frag_len = (word & 0x7fff_ffff) as usize;
        if frag_len > 4 * 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ONC-RPC fragment exceeds 4 MiB",
            ));
        }
        let prev = assembled.len();
        assembled.resize(prev + frag_len, 0);
        stream.read_exact(&mut assembled[prev..]).await?;
        if is_last {
            break;
        }
    }
    Ok(assembled)
}

async fn write_rpc_record(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let hdr = (0x8000_0000u32 | (payload.len() as u32)).to_be_bytes();
    stream.write_all(&hdr).await?;
    stream.write_all(payload).await?;
    Ok(())
}

fn parse_auth_sys_uid(bytes: &[u8]) -> Option<u32> {
    let mut r = XdrReader::new(bytes);
    let _stamp = r.read_u32()?;
    let _machinename = r.read_string()?;
    r.read_u32()
}

fn encode_fh(id: u64) -> [u8; 16] {
    let mut fh = [0u8; 16];
    fh[..8].copy_from_slice(b"H2CNFSv3");
    fh[8..].copy_from_slice(&id.to_be_bytes());
    fh
}

fn decode_fh(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 16 || &bytes[..8] != b"H2CNFSv3" {
        return None;
    }
    Some(u64::from_be_bytes(bytes[8..16].try_into().ok()?))
}

fn build_rpc_accepted_header(xid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    xdr_push_u32(&mut out, xid);
    xdr_push_u32(&mut out, 1); // REPLY
    xdr_push_u32(&mut out, 0); // MSG_ACCEPTED
    xdr_push_u32(&mut out, 0); // AUTH_NONE verf
    xdr_push_opaque(&mut out, &[]);
    xdr_push_u32(&mut out, 0); // SUCCESS
    out
}

fn build_rpc_garbage_args_reply(xid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    xdr_push_u32(&mut out, xid);
    xdr_push_u32(&mut out, 1);
    xdr_push_u32(&mut out, 0);
    xdr_push_u32(&mut out, 0);
    xdr_push_opaque(&mut out, &[]);
    xdr_push_u32(&mut out, 4); // GARBAGE_ARGS
    out
}

/// Encode 84-byte XDR `fattr3` structure (RFC 1813 §2.5).
fn encode_fattr3(out: &mut Vec<u8>, is_dir: bool, size: u64, fileid: u64, uid: u32) {
    xdr_push_u32(out, if is_dir { NF3DIR } else { NF3REG });
    xdr_push_u32(out, if is_dir { 0o0750 } else { 0o0640 });
    xdr_push_u32(out, 1); // nlink
    xdr_push_u32(out, uid);
    xdr_push_u32(out, uid);
    xdr_push_u64(out, size);
    xdr_push_u64(out, size);
    xdr_push_u32(out, 0); // rdev specdata1
    xdr_push_u32(out, 0); // rdev specdata2
    xdr_push_u64(out, 1); // fsid
    xdr_push_u64(out, fileid);
    for _ in 0..3 {
        xdr_push_u32(out, 1_800_000_000); // atime/mtime/ctime seconds
        xdr_push_u32(out, 0); // nseconds
    }
}

fn xdr_push_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_be_bytes());
}

fn xdr_push_u64(out: &mut Vec<u8>, val: u64) {
    out.extend_from_slice(&val.to_be_bytes());
}

fn xdr_push_opaque(out: &mut Vec<u8>, bytes: &[u8]) {
    xdr_push_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
    let pad = (4 - (bytes.len() % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
}

fn xdr_push_string(out: &mut Vec<u8>, s: &str) {
    xdr_push_opaque(out, s.as_bytes());
}

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn skip(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n).min(self.buf.len());
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().ok()?);
        self.pos += 4;
        Some(v)
    }

    fn read_u64(&mut self) -> Option<u64> {
        let hi = u64::from(self.read_u32()?);
        let lo = u64::from(self.read_u32()?);
        Some((hi << 32) | lo)
    }

    fn read_opaque(&mut self) -> Option<Vec<u8>> {
        let len = self.read_u32()? as usize;
        let pad = (4 - (len % 4)) % 4;
        if self.pos + len + pad > self.buf.len() {
            return None;
        }
        let data = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len + pad;
        Some(data)
    }

    fn read_string(&mut self) -> Option<String> {
        let bytes = self.read_opaque()?;
        String::from_utf8(bytes).ok()
    }
}
