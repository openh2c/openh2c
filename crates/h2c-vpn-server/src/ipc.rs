//! Local POP Unix-Domain-Socket Control IPC (`/run/h2c/popd.sock`).
//!
//! Allows C-ABI server plugins running inside third-party VPN server processes (such as
//! `libh2c_openvpn_plugin.so` inside `openvpn`, WireGuard Netlink watchers, or strongSwan scripts)
//! to synchronously authenticate peers and generate dynamic Cloud VLAN configurations through the
//! local POP's running `h2c-popd` daemon without spawning an async runtime inside C callbacks.

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream as StdUnixStream,
    path::Path,
    sync::Arc,
    time::Duration,
};

use h2c_core::cbor::{from_cbor_bytes, to_canonical_cbor};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
use tracing::warn;

use crate::{
    engine::CloudVlanPopEngine,
    error::{PluginError, Result},
    plugins::{OpenVpnServerPlugin, WireGuardServerPlugin},
};

const MAX_IPC_FRAME_LEN: usize = 128 * 1024;

/// Local POP IPC requests sent from `libh2c_openvpn_plugin.so` or POP hooks to `h2c-popd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PopIpcRequest {
    Status,
    OpenVpnTlsVerify {
        common_name: String,
        cert_sha256: [u8; 32],
    },
    OpenVpnClientConnect {
        common_name: String,
        cert_sha256: [u8; 32],
    },
    OpenVpnClientDisconnect {
        common_name: String,
        cert_sha256: [u8; 32],
    },
    WireGuardPeerConnect {
        wg_interface: String,
        public_key: [u8; 32],
    },
    WireGuardPeerDisconnect {
        wg_interface: String,
        public_key: [u8; 32],
    },
}

/// Local POP IPC responses returned by `h2c-popd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PopIpcResponse {
    Ok,
    Status {
        provider_id: String,
        pop_id: String,
        trunk_addr: String,
        active_vlans: usize,
    },
    OpenVpnConnected {
        ccd_config: String,
        assigned_ipv4: String,
        assigned_ipv6: String,
    },
    WireGuardConnected {
        allowed_ips: Vec<String>,
        linux_commands: Vec<String>,
    },
    Error {
        message: String,
    },
}

/// Spawn the async Unix-socket IPC listener for `h2c-popd` at `socket_path`.
pub fn spawn_pop_ipc_server(
    socket_path: &Path,
    engine: Arc<CloudVlanPopEngine>,
) -> Result<tokio::task::JoinHandle<()>> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| PluginError::TrunkIo(format!("mkdir {}: {e}", parent.display())))?;
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| PluginError::TrunkIo(format!("bind Unix socket {}: {e}", socket_path.display())))?;

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let eng = Arc::clone(&engine);
            tokio::spawn(async move {
                if let Err(err) = handle_ipc_connection(stream, eng).await {
                    warn!(%err, "local POP IPC connection error");
                }
            });
        }
    });

    Ok(handle)
}

async fn handle_ipc_connection(
    mut stream: UnixStream,
    engine: Arc<CloudVlanPopEngine>,
) -> Result<()> {
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return Ok(());
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_IPC_FRAME_LEN {
        return Err(PluginError::TrunkIo("IPC request exceeds max size".to_string()));
    }
    let mut req_bytes = vec![0u8; len];
    stream
        .read_exact(&mut req_bytes)
        .await
        .map_err(|e| PluginError::TrunkIo(format!("IPC read: {e}")))?;

    let req: PopIpcRequest = from_cbor_bytes(&req_bytes)?;
    let resp = dispatch_ipc_request(req, &engine).await;

    let resp_bytes = to_canonical_cbor(&resp)?;
    let resp_len = (resp_bytes.len() as u32).to_be_bytes();
    stream
        .write_all(&resp_len)
        .await
        .map_err(|e| PluginError::TrunkIo(format!("IPC write len: {e}")))?;
    stream
        .write_all(&resp_bytes)
        .await
        .map_err(|e| PluginError::TrunkIo(format!("IPC write body: {e}")))?;
    let _ = stream.flush().await;
    Ok(())
}

async fn dispatch_ipc_request(req: PopIpcRequest, engine: &Arc<CloudVlanPopEngine>) -> PopIpcResponse {
    match req {
        PopIpcRequest::Status => PopIpcResponse::Status {
            provider_id: engine.provider_id().to_string(),
            pop_id: engine.pop_id().to_string(),
            trunk_addr: engine.trunk_listen_addr().to_string(),
            active_vlans: engine.active_vlan_count().await,
        },
        PopIpcRequest::OpenVpnTlsVerify {
            common_name,
            cert_sha256,
        } => {
            // Pre-flight check that the client certificate is enrolled in an active H2C Cloud VLAN
            let peer = h2c_core::VpnPeerIdentity::OpenVpn {
                common_name,
                cert_sha256,
            };
            match engine.on_peer_connect(peer.clone()).await {
                Ok(_) => {
                    // Detach pre-flight reservation until CLIENT_CONNECT_V2 fires
                    let _ = engine.on_peer_disconnect(&peer).await;
                    PopIpcResponse::Ok
                }
                Err(e) => PopIpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PopIpcRequest::OpenVpnClientConnect {
            common_name,
            cert_sha256,
        } => {
            let ovpn = OpenVpnServerPlugin::new(Arc::clone(engine));
            match ovpn.on_client_connect(common_name, cert_sha256).await {
                Ok((cfg, _rx)) => PopIpcResponse::OpenVpnConnected {
                    ccd_config: cfg.to_ccd_string(),
                    assigned_ipv4: cfg.session.assigned_ipv4.to_string(),
                    assigned_ipv6: cfg.session.assigned_ipv6.to_string(),
                },
                Err(e) => PopIpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PopIpcRequest::OpenVpnClientDisconnect {
            common_name,
            cert_sha256,
        } => {
            let ovpn = OpenVpnServerPlugin::new(Arc::clone(engine));
            match ovpn.on_client_disconnect(common_name, cert_sha256).await {
                Ok(()) => PopIpcResponse::Ok,
                Err(e) => PopIpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PopIpcRequest::WireGuardPeerConnect {
            wg_interface,
            public_key,
        } => {
            let wg = WireGuardServerPlugin::new(wg_interface, Arc::clone(engine));
            match wg.on_peer_handshake(public_key).await {
                Ok((dir, _rx)) => PopIpcResponse::WireGuardConnected {
                    allowed_ips: dir.server_peer_allowed_ips,
                    linux_commands: dir.linux_commands,
                },
                Err(e) => PopIpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PopIpcRequest::WireGuardPeerDisconnect {
            wg_interface,
            public_key,
        } => {
            let wg = WireGuardServerPlugin::new(wg_interface, Arc::clone(engine));
            match wg.on_peer_removed(public_key).await {
                Ok(()) => PopIpcResponse::Ok,
                Err(e) => PopIpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
    }
}

/// Synchronous blocking Unix-socket client used directly inside C FFI callbacks
/// (such as `libh2c_openvpn_plugin.so`).
pub fn sync_ipc_call(socket_path: &Path, request: &PopIpcRequest) -> Result<PopIpcResponse> {
    let mut stream = StdUnixStream::connect(socket_path).map_err(|e| {
        PluginError::TrunkIo(format!(
            "connect h2c-popd socket {}: {e}",
            socket_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req_bytes = to_canonical_cbor(request)?;
    let req_len = (req_bytes.len() as u32).to_be_bytes();
    stream
        .write_all(&req_len)
        .and_then(|()| stream.write_all(&req_bytes))
        .and_then(|()| stream.flush())
        .map_err(|e| PluginError::TrunkIo(format!("IPC sync write: {e}")))?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| PluginError::TrunkIo(format!("IPC sync read len: {e}")))?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len > MAX_IPC_FRAME_LEN {
        return Err(PluginError::TrunkIo(
            "IPC sync response exceeds max size".to_string(),
        ));
    }
    let mut resp_bytes = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp_bytes)
        .map_err(|e| PluginError::TrunkIo(format!("IPC sync read body: {e}")))?;

    Ok(from_cbor_bytes(&resp_bytes)?)
}
