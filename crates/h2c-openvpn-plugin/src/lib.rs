//! OpenVPN Server C-Plugin Shared Library (`libh2c_openvpn_plugin.so`).
//!
//! Exports the ABI-stable OpenVPN server plugin entrypoints (`openvpn-plugin.h`):
//! - [`openvpn_plugin_open_v1`]
//! - [`openvpn_plugin_func_v1`]
//! - [`openvpn_plugin_close_v1`]
//! - [`openvpn_plugin_abort_v1`]
//!
//! Usage in an OpenVPN server `server.conf`:
//! ```text
//! plugin /usr/lib/openvpn/plugins/libh2c_openvpn_plugin.so /run/h2c/popd.sock
//! ```
//!
//! Unmodified OpenVPN clients simply connect to the VPN provider's OpenVPN server IP.
//! On `TLS_VERIFY`, `CLIENT_CONNECT`, and `CLIENT_DISCONNECT`, this plugin reads `common_name`
//! and `tls_digest_sha256_0` from OpenVPN's `envp`, queries the local POP's `h2c-popd` over
//! Unix domain socket IPC, and writes the client's Cloud VLAN `ifconfig-push`, `push "route ..."`,
//! and `iroute` configuration directly into OpenVPN's dynamic `client-connect` file (`argv[1]`).

use std::{
    ffi::{CStr, c_char, c_int, c_uint, c_void},
    path::{Path, PathBuf},
};

use h2c_vpn_server::{PopIpcRequest, PopIpcResponse, sync_ipc_call};

/// OpenVPN `openvpn-plugin.h` callback type IDs.
pub const OPENVPN_PLUGIN_TLS_VERIFY: c_int = 0;
pub const OPENVPN_PLUGIN_CLIENT_CONNECT: c_int = 3;
pub const OPENVPN_PLUGIN_CLIENT_DISCONNECT: c_int = 4;

/// OpenVPN `openvpn-plugin.h` callback return status codes.
pub const OPENVPN_PLUGIN_FUNC_SUCCESS: c_int = 0;
pub const OPENVPN_PLUGIN_FUNC_ERROR: c_int = 1;

const DEFAULT_POPD_SOCKET: &str = "/tmp/h2c-popd.sock";

/// Opaque plugin handle allocated per OpenVPN server instance.
pub struct OpenVpnPluginContext {
    popd_socket_path: PathBuf,
}

/// `openvpn_plugin_open_v1(unsigned int *type_mask, const char * const argv[], const char * const envp[])`
///
/// Registers callbacks for `TLS_VERIFY`, `CLIENT_CONNECT`, and `CLIENT_DISCONNECT`.
///
/// # Safety
/// `type_mask` must be a valid writable pointer to `c_uint`, and `argv` (if non-null) must be a
/// NULL-terminated array of valid C string pointers as guaranteed by OpenVPN's plugin loader.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openvpn_plugin_open_v1(
    type_mask: *mut c_uint,
    argv: *const *const c_char,
    _envp: *const *const c_char,
) -> *mut c_void {
    let res = std::panic::catch_unwind(|| {
        if type_mask.is_null() {
            return std::ptr::null_mut();
        }
        let mask = (1u32 << OPENVPN_PLUGIN_TLS_VERIFY)
            | (1u32 << OPENVPN_PLUGIN_CLIENT_CONNECT)
            | (1u32 << OPENVPN_PLUGIN_CLIENT_DISCONNECT);
        // SAFETY: Checked `type_mask` is non-null above.
        unsafe {
            *type_mask = mask;
        }

        // argv[0] is the shared library path; optional argv[1] is the h2c-popd Unix socket path.
        let socket_path = unsafe { read_c_string_array_elem(argv, 1) }
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_POPD_SOCKET));

        let ctx = Box::new(OpenVpnPluginContext {
            popd_socket_path: socket_path,
        });
        Box::into_raw(ctx).cast::<c_void>()
    });

    res.unwrap_or(std::ptr::null_mut())
}

/// `openvpn_plugin_func_v1(openvpn_plugin_handle_t handle, const int type, const char * const argv[], const char * const envp[])`
///
/// Invoked by OpenVPN on TLS certificate verification, client connect, and client disconnect.
///
/// # Safety
/// `handle` must be a pointer returned by [`openvpn_plugin_open_v1`], and `argv`/`envp` must be
/// NULL-terminated C string arrays as provided by OpenVPN.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openvpn_plugin_func_v1(
    handle: *mut c_void,
    callback_type: c_int,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    let res = std::panic::catch_unwind(|| {
        if handle.is_null() {
            return OPENVPN_PLUGIN_FUNC_ERROR;
        }
        // SAFETY: `handle` was allocated by `Box::into_raw` in `openvpn_plugin_open_v1`.
        let ctx = unsafe { &*(handle.cast::<OpenVpnPluginContext>()) };
        let env_pairs = unsafe { parse_c_envp(envp) };

        match callback_type {
            OPENVPN_PLUGIN_TLS_VERIFY => {
                // Depth > 0 corresponds to CA / intermediate chain verification; only check leaf (depth == "0").
                let depth = unsafe { read_c_string_array_elem(argv, 1) }.unwrap_or_default();
                if !depth.is_empty() && depth != "0" {
                    return OPENVPN_PLUGIN_FUNC_SUCCESS;
                }
                let Some((cn, cert_sha256)) = extract_peer_credentials(&env_pairs) else {
                    return OPENVPN_PLUGIN_FUNC_ERROR;
                };
                match sync_ipc_call(
                    &ctx.popd_socket_path,
                    &PopIpcRequest::OpenVpnTlsVerify {
                        common_name: cn,
                        cert_sha256,
                    },
                ) {
                    Ok(PopIpcResponse::Ok) => OPENVPN_PLUGIN_FUNC_SUCCESS,
                    _ => OPENVPN_PLUGIN_FUNC_ERROR,
                }
            }
            OPENVPN_PLUGIN_CLIENT_CONNECT => {
                // OpenVPN passes the dynamic client-connect config file path in `argv[1]`.
                let Some(ccd_file_path) = (unsafe { read_c_string_array_elem(argv, 1) }) else {
                    return OPENVPN_PLUGIN_FUNC_ERROR;
                };
                let Some((cn, cert_sha256)) = extract_peer_credentials(&env_pairs) else {
                    return OPENVPN_PLUGIN_FUNC_ERROR;
                };
                handle_client_connect_to_file(
                    &ctx.popd_socket_path,
                    &cn,
                    cert_sha256,
                    Path::new(&ccd_file_path),
                )
            }
            OPENVPN_PLUGIN_CLIENT_DISCONNECT => {
                if let Some((cn, cert_sha256)) = extract_peer_credentials(&env_pairs) {
                    let _ = sync_ipc_call(
                        &ctx.popd_socket_path,
                        &PopIpcRequest::OpenVpnClientDisconnect {
                            common_name: cn,
                            cert_sha256,
                        },
                    );
                }
                OPENVPN_PLUGIN_FUNC_SUCCESS
            }
            _ => OPENVPN_PLUGIN_FUNC_SUCCESS,
        }
    });

    res.unwrap_or(OPENVPN_PLUGIN_FUNC_ERROR)
}

/// `openvpn_plugin_close_v1(openvpn_plugin_handle_t handle)`
///
/// # Safety
/// `handle` must be null or a valid pointer returned by [`openvpn_plugin_open_v1`] and not yet closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openvpn_plugin_close_v1(handle: *mut c_void) {
    let _ = std::panic::catch_unwind(|| {
        if !handle.is_null() {
            // SAFETY: Reclaims the Box allocated in `openvpn_plugin_open_v1`.
            unsafe {
                drop(Box::from_raw(handle.cast::<OpenVpnPluginContext>()));
            }
        }
    });
}

/// `openvpn_plugin_abort_v1(openvpn_plugin_handle_t handle)`
///
/// # Safety
/// `handle` must be null or a valid pointer returned by [`openvpn_plugin_open_v1`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openvpn_plugin_abort_v1(handle: *mut c_void) {
    unsafe {
        openvpn_plugin_close_v1(handle);
    }
}

fn handle_client_connect_to_file(
    popd_socket: &Path,
    common_name: &str,
    cert_sha256: [u8; 32],
    ccd_output_file: &Path,
) -> c_int {
    match sync_ipc_call(
        popd_socket,
        &PopIpcRequest::OpenVpnClientConnect {
            common_name: common_name.to_string(),
            cert_sha256,
        },
    ) {
        Ok(PopIpcResponse::OpenVpnConnected { ccd_config, .. }) => {
            if std::fs::write(ccd_output_file, ccd_config).is_ok() {
                OPENVPN_PLUGIN_FUNC_SUCCESS
            } else {
                OPENVPN_PLUGIN_FUNC_ERROR
            }
        }
        _ => OPENVPN_PLUGIN_FUNC_ERROR,
    }
}

fn extract_peer_credentials(env_pairs: &[(String, String)]) -> Option<(String, [u8; 32])> {
    let cn = env_pairs
        .iter()
        .find(|(k, _)| k == "common_name" || k == "X509_0_CN")
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| !s.is_empty())?;

    // OpenVPN formats `tls_digest_sha256_0` either as colon-separated hex (`aa:bb:cc...`) or raw 64-char hex.
    let raw_digest = env_pairs
        .iter()
        .find(|(k, _)| k == "tls_digest_sha256_0" || k == "tls_digest_0")
        .map(|(_, v)| v.replace(':', ""))?;

    let decoded = hex::decode(raw_digest.trim()).ok()?;
    let digest: [u8; 32] = decoded.try_into().ok()?;
    Some((cn, digest))
}

unsafe fn read_c_string_array_elem(arr: *const *const c_char, target_idx: usize) -> Option<String> {
    if arr.is_null() {
        return None;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Caller guarantees `arr` is NULL-terminated; we stop immediately upon hitting null!
        let ptr = unsafe { *arr.add(idx) };
        if ptr.is_null() {
            return None;
        }
        if idx == target_idx {
            let s = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?.to_string();
            return Some(s);
        }
        idx += 1;
    }
}

unsafe fn parse_c_envp(envp: *const *const c_char) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if envp.is_null() {
        return out;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: OpenVPN terminates `envp` with a NULL pointer.
        let ptr = unsafe { *envp.add(idx) };
        if ptr.is_null() {
            break;
        }
        if let Ok(entry) = unsafe { CStr::from_ptr(ptr) }.to_str()
            && let Some((k, v)) = entry.split_once('=')
        {
            out.push((k.to_string(), v.to_string()));
        }
        idx += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::{ffi::CString, net::Ipv4Addr};

    use h2c_advd::{
        AdvdClient, AdvdNode, ProviderAuthPolicy, RouteStore, StoreConfig, spawn_server, unix_now,
    };
    use h2c_core::{
        AdvertisedVpnServer, CapabilityRule, CloudVlanDescriptor, CloudVlanParams, H2cDomain,
        IpCidr, Ipv4Cidr, MembershipIssueParams, PopOperationalIdentity, RootIdentity,
        VlanMemberRole, VlanMembershipCert, VpnPeerIdentity, VpnTransport,
    };
    use h2c_vpn_server::{CloudVlanPopEngine, PopEngineConfig, spawn_pop_ipc_server};

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c_ffi_openvpn_server_plugin_full_lifecycle_against_live_popd_and_advd() {
        let now = unix_now();

        // 1. Start h2c-advd & provision #my-home with an OpenVPN HomeGateway router
        let store = RouteStore::open(StoreConfig::default(), Vec::new())
            .await
            .unwrap();
        let (advd_addr, _advd_srv) = spawn_server(
            AdvdNode::new(store, ProviderAuthPolicy::Open).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();
        let advd_url = format!("http://{advd_addr}");
        let admin = AdvdClient::new(&advd_url).unwrap();

        let root = RootIdentity::generate().unwrap();
        let home_lan: IpCidr = "192.168.88.0/24".parse().unwrap();
        let vlan = CloudVlanDescriptor::issue(
            &root,
            CloudVlanParams {
                domain: H2cDomain::new("#my-home").unwrap(),
                ipv4_cidr: Some(Ipv4Cidr::new(Ipv4Addr::new(10, 220, 10, 0), 24).unwrap()),
                routed_home_cidrs: vec![home_lan],
                dns_servers: vec!["192.168.88.1".parse().unwrap()],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        admin.register_vlan(&vlan).await.unwrap();

        let cert_digest = [0x5e; 32];
        let ovpn_home_gw = VlanMembershipCert::issue(
            &root,
            &vlan,
            MembershipIssueParams {
                member_label: "openwrt-home-router".to_string(),
                peer_identity: VpnPeerIdentity::OpenVpn {
                    common_name: "openwrt-home-router".to_string(),
                    cert_sha256: cert_digest,
                },
                role: VlanMemberRole::HomeGateway {
                    lan_cidrs: vec![home_lan],
                },
                assigned_ipv4: Ipv4Addr::new(10, 220, 10, 1),
                assigned_ipv6: root.ipv6_prefix().gateway_addr(),
                capabilities: vec![CapabilityRule::AllowAll],
                epoch: 1,
                issued_at_unix: now - 10,
                expires_at_unix: now + 3600,
            },
        )
        .unwrap();
        admin.register_member(&ovpn_home_gw).await.unwrap();

        // 2. Start h2c-popd engine & local Unix IPC socket
        let pop = PopOperationalIdentity::generate("as64512.pop-ovpn1").unwrap();
        let del = root.delegate_pop(&pop, 1, now - 10, now + 3600).unwrap();
        let (engine, _trunk) = CloudVlanPopEngine::start(
            pop,
            AdvdClient::new(&advd_url).unwrap(),
            PopEngineConfig {
                provider_id: "as64512".to_string(),
                trunk_bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertised_vpn_servers: vec![AdvertisedVpnServer {
                    server_ip: "203.0.113.88".parse().unwrap(),
                    port: 1194,
                    transport: VpnTransport::OpenVpn,
                    server_public_id: None,
                    region: None,
                }],
            },
        )
        .await
        .unwrap();
        engine.install_pop_delegation(del).await.unwrap();

        let rnd = hex::encode(h2c_core::crypto::hash::random_array::<6>().unwrap());
        let ipc_sock = std::env::temp_dir().join(format!("h2c-popd-ffi-{rnd}.sock"));
        let ccd_out = std::env::temp_dir().join(format!("h2c-ovpn-ccd-{rnd}.conf"));
        let _ipc_srv = spawn_pop_ipc_server(&ipc_sock, engine).unwrap();

        // 3. Exercise the exported C FFI entrypoints on a blocking thread (mirroring OpenVPN's C process!)
        let sock_str = ipc_sock.to_str().unwrap().to_string();
        let ccd_str = ccd_out.to_str().unwrap().to_string();
        let digest_colon_hex = cert_digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");

        tokio::task::spawn_blocking(move || {
            let arg0 = CString::new("libh2c_openvpn_plugin.so").unwrap();
            let arg1 = CString::new(sock_str).unwrap();
            let open_argv = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];
            let empty_env = [std::ptr::null()];

            let mut mask: c_uint = 0;
            let handle =
                unsafe { openvpn_plugin_open_v1(&mut mask, open_argv.as_ptr(), empty_env.as_ptr()) };
            assert!(!handle.is_null());
            assert_ne!(mask & (1 << OPENVPN_PLUGIN_CLIENT_CONNECT), 0);

            let env_cn = CString::new("common_name=openwrt-home-router").unwrap();
            let env_fp = CString::new(format!("tls_digest_sha256_0={digest_colon_hex}")).unwrap();
            let envp = [env_cn.as_ptr(), env_fp.as_ptr(), std::ptr::null()];

            // TLS_VERIFY leaf (depth "0") succeeds
            let depth0 = CString::new("0").unwrap();
            let tls_argv = [arg0.as_ptr(), depth0.as_ptr(), std::ptr::null()];
            let tls_rc = unsafe {
                openvpn_plugin_func_v1(
                    handle,
                    OPENVPN_PLUGIN_TLS_VERIFY,
                    tls_argv.as_ptr(),
                    envp.as_ptr(),
                )
            };
            assert_eq!(tls_rc, OPENVPN_PLUGIN_FUNC_SUCCESS);

            // CLIENT_CONNECT writes dynamic CCD file to argv[1]
            let ccd_arg = CString::new(ccd_str.clone()).unwrap();
            let cc_argv = [arg0.as_ptr(), ccd_arg.as_ptr(), std::ptr::null()];
            let cc_rc = unsafe {
                openvpn_plugin_func_v1(
                    handle,
                    OPENVPN_PLUGIN_CLIENT_CONNECT,
                    cc_argv.as_ptr(),
                    envp.as_ptr(),
                )
            };
            assert_eq!(cc_rc, OPENVPN_PLUGIN_FUNC_SUCCESS);

            let generated_ccd = std::fs::read_to_string(&ccd_str).unwrap();
            assert!(generated_ccd.contains("ifconfig-push 10.220.10.1 255.255.255.0"));
            assert!(generated_ccd.contains("iroute 192.168.88.0 255.255.255.0"));
            assert!(generated_ccd.contains("push \"dhcp-option DNS 192.168.88.1\""));

            // CLIENT_DISCONNECT & plugin close
            let disc_rc = unsafe {
                openvpn_plugin_func_v1(
                    handle,
                    OPENVPN_PLUGIN_CLIENT_DISCONNECT,
                    open_argv.as_ptr(),
                    envp.as_ptr(),
                )
            };
            assert_eq!(disc_rc, OPENVPN_PLUGIN_FUNC_SUCCESS);
            unsafe { openvpn_plugin_close_v1(handle) };
        })
        .await
        .unwrap();

        let _ = std::fs::remove_file(&ipc_sock);
        let _ = std::fs::remove_file(&ccd_out);
    }
}
