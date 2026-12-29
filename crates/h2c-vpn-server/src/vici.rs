//! Authentic strongSwan Binary VICI (Versatile IKE Control Interface) Wire Protocol Codec
//! and Unix-Socket Event Bridge (`/var/run/charon.vici`).
//!
//! Implements strongSwan `libcharon/plugins/vici` framing in 100% safe Rust:
//! - 4-byte big-endian length-prefixed transport packets (`CMD_REQUEST = 0`, `CMD_RESPONSE = 1`,
//!   `EVENT_REGISTER = 3`, `EVENT_CONFIRM = 5`, `EVENT = 7`).
//! - Hierarchical message elements (`SECTION_START = 1`, `SECTION_END = 2`, `KEY_VALUE = 3`,
//!   `LIST_START = 4`, `LIST_ITEM = 5`, `LIST_END = 6`).
//! - Live `ike-updown` event bridge attaching unmodified IKEv2 IPsec clients to their H2C Cloud VLAN.

use std::{collections::BTreeMap, path::Path, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
};
use tracing::{debug, info, warn};

use crate::{
    error::{PluginError, Result},
    plugins::IpsecStrongSwanPlugin,
};

const PKT_CMD_REQUEST: u8 = 0;
const PKT_CMD_RESPONSE: u8 = 1;
const PKT_CMD_UNKNOWN: u8 = 2;
const PKT_EVENT_REGISTER: u8 = 3;
const PKT_EVENT_UNREGISTER: u8 = 4;
const PKT_EVENT_CONFIRM: u8 = 5;
const PKT_EVENT_UNKNOWN: u8 = 6;
const PKT_EVENT: u8 = 7;

const ELEM_SECTION_START: u8 = 1;
const ELEM_SECTION_END: u8 = 2;
const ELEM_KEY_VALUE: u8 = 3;
const ELEM_LIST_START: u8 = 4;
const ELEM_LIST_ITEM: u8 = 5;
const ELEM_LIST_END: u8 = 6;

const MAX_VICI_FRAME_LEN: usize = 1024 * 1024;

/// Value node inside a strongSwan VICI hierarchical message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViciNode {
    Value(Vec<u8>),
    List(Vec<Vec<u8>>),
    Section(ViciSection),
}

/// Hierarchical dictionary section in a VICI message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViciSection {
    pub entries: BTreeMap<String, ViciNode>,
}

impl ViciSection {
    /// Insert a UTF-8 key-value pair.
    pub fn insert_str(&mut self, key: impl Into<String>, val: impl AsRef<str>) {
        self.entries
            .insert(key.into(), ViciNode::Value(val.as_ref().as_bytes().to_vec()));
    }

    /// Insert a list of UTF-8 strings.
    pub fn insert_list<I, S>(&mut self, key: impl Into<String>, items: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let list = items
            .into_iter()
            .map(|s| s.as_ref().as_bytes().to_vec())
            .collect();
        self.entries.insert(key.into(), ViciNode::List(list));
    }

    /// Insert a nested section.
    pub fn insert_section(&mut self, key: impl Into<String>, section: ViciSection) {
        self.entries.insert(key.into(), ViciNode::Section(section));
    }

    /// Read a UTF-8 string value by key.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.entries.get(key) {
            Some(ViciNode::Value(b)) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    /// Read a nested section by key.
    #[must_use]
    pub fn get_section(&self, key: &str) -> Option<&ViciSection> {
        match self.entries.get(key) {
            Some(ViciNode::Section(s)) => Some(s),
            _ => None,
        }
    }

    /// Encode this VICI message tree into strongSwan's binary element format.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        for (key, node) in &self.entries {
            write_vici_name_checked(key)?;
            match node {
                ViciNode::Value(val) => {
                    let vlen = u16::try_from(val.len()).map_err(|_| {
                        PluginError::TrunkIo("VICI value exceeds 65535 bytes".to_string())
                    })?;
                    out.push(ELEM_KEY_VALUE);
                    out.push(key.len() as u8);
                    out.extend_from_slice(key.as_bytes());
                    out.extend_from_slice(&vlen.to_be_bytes());
                    out.extend_from_slice(val);
                }
                ViciNode::List(items) => {
                    out.push(ELEM_LIST_START);
                    out.push(key.len() as u8);
                    out.extend_from_slice(key.as_bytes());
                    for item in items {
                        let ilen = u16::try_from(item.len()).map_err(|_| {
                            PluginError::TrunkIo("VICI list item exceeds 65535 bytes".to_string())
                        })?;
                        out.push(ELEM_LIST_ITEM);
                        out.extend_from_slice(&ilen.to_be_bytes());
                        out.extend_from_slice(item);
                    }
                    out.push(ELEM_LIST_END);
                }
                ViciNode::Section(sec) => {
                    out.push(ELEM_SECTION_START);
                    out.push(key.len() as u8);
                    out.extend_from_slice(key.as_bytes());
                    sec.encode_into(out)?;
                    out.push(ELEM_SECTION_END);
                }
            }
        }
        Ok(())
    }

    /// Decode a VICI message tree from strongSwan's binary element format.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut pos = 0;
        let (sec, consumed_root) = Self::decode_inner(bytes, &mut pos, true)?;
        if !consumed_root || pos != bytes.len() {
            return Err(PluginError::TrunkIo(
                "unbalanced VICI section markers".to_string(),
            ));
        }
        Ok(sec)
    }

    fn decode_inner(bytes: &[u8], pos: &mut usize, is_root: bool) -> Result<(Self, bool)> {
        let mut entries = BTreeMap::new();
        while *pos < bytes.len() {
            let tag = bytes[*pos];
            *pos += 1;
            match tag {
                ELEM_SECTION_END => {
                    if is_root {
                        return Err(PluginError::TrunkIo(
                            "unexpected VICI SECTION_END at root".to_string(),
                        ));
                    }
                    return Ok((Self { entries }, true));
                }
                ELEM_SECTION_START => {
                    let name = read_name(bytes, pos)?;
                    let (child, closed) = Self::decode_inner(bytes, pos, false)?;
                    if !closed {
                        return Err(PluginError::TrunkIo(
                            "unclosed VICI SECTION_START".to_string(),
                        ));
                    }
                    entries.insert(name, ViciNode::Section(child));
                }
                ELEM_KEY_VALUE => {
                    let key = read_name(bytes, pos)?;
                    let val = read_u16_blob(bytes, pos)?;
                    entries.insert(key, ViciNode::Value(val));
                }
                ELEM_LIST_START => {
                    let key = read_name(bytes, pos)?;
                    let mut items = Vec::new();
                    loop {
                        if *pos >= bytes.len() {
                            return Err(PluginError::TrunkIo(
                                "unclosed VICI LIST_START".to_string(),
                            ));
                        }
                        let ltag = bytes[*pos];
                        *pos += 1;
                        if ltag == ELEM_LIST_END {
                            break;
                        }
                        if ltag != ELEM_LIST_ITEM {
                            return Err(PluginError::TrunkIo(format!(
                                "unexpected element {ltag} inside VICI list"
                            )));
                        }
                        items.push(read_u16_blob(bytes, pos)?);
                    }
                    entries.insert(key, ViciNode::List(items));
                }
                other => {
                    return Err(PluginError::TrunkIo(format!(
                        "unknown VICI element tag {other}"
                    )));
                }
            }
        }
        Ok((Self { entries }, is_root))
    }
}

/// Top-level strongSwan VICI transport packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViciPacket {
    CmdRequest { name: String, payload: ViciSection },
    CmdResponse { payload: ViciSection },
    CmdUnknown,
    EventRegister { name: String },
    EventUnregister { name: String },
    EventConfirm,
    EventUnknown,
    Event { name: String, payload: ViciSection },
}

impl ViciPacket {
    /// Encode this VICI packet without the outer 4-byte length prefix.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::CmdRequest { name, payload } => {
                write_vici_name_checked(name)?;
                out.push(PKT_CMD_REQUEST);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(&payload.encode()?);
            }
            Self::CmdResponse { payload } => {
                out.push(PKT_CMD_RESPONSE);
                out.extend_from_slice(&payload.encode()?);
            }
            Self::CmdUnknown => out.push(PKT_CMD_UNKNOWN),
            Self::EventRegister { name } => {
                write_vici_name_checked(name)?;
                out.push(PKT_EVENT_REGISTER);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
            }
            Self::EventUnregister { name } => {
                write_vici_name_checked(name)?;
                out.push(PKT_EVENT_UNREGISTER);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
            }
            Self::EventConfirm => out.push(PKT_EVENT_CONFIRM),
            Self::EventUnknown => out.push(PKT_EVENT_UNKNOWN),
            Self::Event { name, payload } => {
                write_vici_name_checked(name)?;
                out.push(PKT_EVENT);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(&payload.encode()?);
            }
        }
        Ok(out)
    }

    /// Decode a VICI packet body (after reading the 4-byte length frame).
    pub fn decode_body(body: &[u8]) -> Result<Self> {
        if body.is_empty() {
            return Err(PluginError::TrunkIo("empty VICI packet body".to_string()));
        }
        let ptype = body[0];
        let mut pos = 1;
        match ptype {
            PKT_CMD_REQUEST => {
                let name = read_name(body, &mut pos)?;
                let payload = ViciSection::decode(&body[pos..])?;
                Ok(Self::CmdRequest { name, payload })
            }
            PKT_CMD_RESPONSE => Ok(Self::CmdResponse {
                payload: ViciSection::decode(&body[pos..])?,
            }),
            PKT_CMD_UNKNOWN => Ok(Self::CmdUnknown),
            PKT_EVENT_REGISTER => Ok(Self::EventRegister {
                name: read_name(body, &mut pos)?,
            }),
            PKT_EVENT_UNREGISTER => Ok(Self::EventUnregister {
                name: read_name(body, &mut pos)?,
            }),
            PKT_EVENT_CONFIRM => Ok(Self::EventConfirm),
            PKT_EVENT_UNKNOWN => Ok(Self::EventUnknown),
            PKT_EVENT => {
                let name = read_name(body, &mut pos)?;
                let payload = ViciSection::decode(&body[pos..])?;
                Ok(Self::Event { name, payload })
            }
            other => Err(PluginError::TrunkIo(format!(
                "unknown VICI packet type {other}"
            ))),
        }
    }
}

/// Write a 4-byte big-endian length-framed [`ViciPacket`] to an async stream.
pub async fn write_vici_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &ViciPacket,
) -> Result<()> {
    let body = pkt.encode_body()?;
    let len = u32::try_from(body.len())
        .map_err(|_| PluginError::TrunkIo("VICI frame too large".to_string()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| PluginError::TrunkIo(format!("VICI write len: {e}")))?;
    writer
        .write_all(&body)
        .await
        .map_err(|e| PluginError::TrunkIo(format!("VICI write body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| PluginError::TrunkIo(format!("VICI flush: {e}")))?;
    Ok(())
}

/// Read a 4-byte big-endian length-framed [`ViciPacket`] from an async stream.
pub async fn read_vici_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ViciPacket> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| PluginError::TrunkIo(format!("VICI read len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_VICI_FRAME_LEN {
        return Err(PluginError::TrunkIo(format!(
            "VICI frame {len} exceeds max {MAX_VICI_FRAME_LEN}"
        )));
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| PluginError::TrunkIo(format!("VICI read body: {e}")))?;
    ViciPacket::decode_body(&body)
}

/// Build a strongSwan VICI `load-pool` command section assigning a peer's static Cloud VLAN virtual IPs.
#[must_use]
pub fn build_vici_pool_command(
    pool_name: &str,
    ipv4: std::net::Ipv4Addr,
    dns: &[std::net::IpAddr],
) -> ViciPacket {
    let mut pool_sec = ViciSection::default();
    pool_sec.insert_str("addrs", format!("{ipv4}/32"));
    if !dns.is_empty() {
        pool_sec.insert_list("dns", dns.iter().map(ToString::to_string));
    }
    let mut root = ViciSection::default();
    root.insert_section(pool_name, pool_sec);
    ViciPacket::CmdRequest {
        name: "load-pool".to_string(),
        payload: root,
    }
}

/// Connect to strongSwan's `/var/run/charon.vici` Unix socket, subscribe to `ike-updown`,
/// and automatically attach/detach unmodified IKEv2 clients in `#my-home`'s Cloud VLAN!
pub async fn run_strongswan_vici_bridge(
    socket_path: &Path,
    plugin: Arc<IpsecStrongSwanPlugin>,
) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
        PluginError::TrunkIo(format!("connect strongSwan VICI {}: {e}", socket_path.display()))
    })?;

    write_vici_packet(
        &mut stream,
        &ViciPacket::EventRegister {
            name: "ike-updown".to_string(),
        },
    )
    .await?;

    match read_vici_packet(&mut stream).await? {
        ViciPacket::EventConfirm => {
            info!(
                vici = %socket_path.display(),
                "registered with strongSwan VICI for ike-updown events"
            );
        }
        other => {
            return Err(PluginError::TrunkIo(format!(
                "expected VICI EventConfirm, got {other:?}"
            )));
        }
    }

    loop {
        let pkt = read_vici_packet(&mut stream).await?;
        if let ViciPacket::Event { name, payload } = pkt
            && name == "ike-updown"
        {
            let is_up = payload.get_str("up").is_some_and(|v| v == "yes");
            // strongSwan nests each IKE_SA under its connection name inside the event section
            for node in payload.entries.values() {
                let ViciNode::Section(sa_sec) = node else {
                    continue;
                };
                let Some(remote_id) = sa_sec.get_str("remote-id") else {
                    continue;
                };
                let cert_hash = sa_sec
                    .get_str("remote-cert-sha256")
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|v| <[u8; 32]>::try_from(v).ok());

                if is_up {
                    match plugin.on_ike_auth(remote_id, cert_hash).await {
                        Ok((cfg, _rx)) => {
                            debug!(
                                remote_id,
                                ipv4 = %cfg.internal_ipv4,
                                xfrm_if_id = cfg.xfrm_if_id,
                                "attached strongSwan IKEv2 peer via VICI"
                            );
                            let pool_cmd = build_vici_pool_command(
                                &format!("h2c-{}", cfg.session.member_label),
                                cfg.internal_ipv4,
                                &cfg.internal_dns,
                            );
                            let _ = write_vici_packet(&mut stream, &pool_cmd).await;
                        }
                        Err(err) => {
                            warn!(remote_id, %err, "rejected unauthorized strongSwan IKEv2 peer");
                        }
                    }
                } else if let Err(err) = plugin.on_ike_down(remote_id, cert_hash).await {
                    warn!(remote_id, %err, "error detaching strongSwan IKEv2 peer");
                }
            }
        }
    }
}

fn write_vici_name_checked(name: &str) -> Result<()> {
    if name.len() > 255 {
        return Err(PluginError::TrunkIo(
            "VICI identifier exceeds 255 bytes".to_string(),
        ));
    }
    Ok(())
}

fn read_name(bytes: &[u8], pos: &mut usize) -> Result<String> {
    if *pos >= bytes.len() {
        return Err(PluginError::TrunkIo("truncated VICI name length".to_string()));
    }
    let len = usize::from(bytes[*pos]);
    *pos += 1;
    if *pos + len > bytes.len() {
        return Err(PluginError::TrunkIo("truncated VICI name".to_string()));
    }
    let s = std::str::from_utf8(&bytes[*pos..*pos + len])
        .map_err(|e| PluginError::TrunkIo(format!("non-UTF8 VICI name: {e}")))?
        .to_string();
    *pos += len;
    Ok(s)
}

fn read_u16_blob(bytes: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    if *pos + 2 > bytes.len() {
        return Err(PluginError::TrunkIo("truncated VICI u16 length".to_string()));
    }
    let len = usize::from(u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]));
    *pos += 2;
    if *pos + len > bytes.len() {
        return Err(PluginError::TrunkIo("truncated VICI value blob".to_string()));
    }
    let out = bytes[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}
