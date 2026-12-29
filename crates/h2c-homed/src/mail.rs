//! Personal & Family Email File Hosting (`mail.home.arpa`):
//! - Stores every email as a standard **RFC 5322 `.eml` file** right inside the unified home storage
//!   (`users/<member_id>/mail/<folder>/<id>.eml` for private member inboxes, and
//!   `family/mail/<folder>/<id>.eml` for shared household bills/notices!).
//! - Automatically indexes `.eml` headers & bodies in the 100% local full-text search engine while
//!   enforcing strict family-member isolation.
//! - Exposes **both** a modern JSON/JMAP-style Mail API (`h2c://` / `h2cs://` / `https://mail.home.arpa`)
//!   **and** a plain-IP **RFC 3501 IMAP4rev1 Server (`TCP 143` / configurable port)** over the
//!   VPN-encrypted Cloud VLAN for native iOS `Mail.app`, macOS `Mail.app`, and Thunderbird!

use std::{net::SocketAddr, sync::Arc};

use base64::prelude::*;
use h2c_advd::unix_now;
use h2c_core::{
    FamilyRole, HomeFeatureService, StorageNamespace,
    crypto::hash::random_array,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use crate::{
    accounts::{AuthenticatedMember, HouseholdDirectory},
    error::{HomeError, Result},
    firewall::HomeFeatureFirewall,
    storage::UnifiedHomeStorage,
};

/// HTTP header authenticating inbound Cloud VLAN MX deliveries from the homeowner's VPN POP.
pub const MX_RELAY_TOKEN_HEADER: &str = "x-h2c-mx-relay-token";

/// Configuration for Inbound Cloud VLAN MX Relay authentication and Outbound SMTP Smart-Host forwarding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailRelayConfig {
    /// 64-hex shared secret authenticating the VPN provider POP's MX-to-Cloud-VLAN forwarder.
    pub mx_relay_token_hex: String,
    /// Optional custom email domain routed to `#my-home` (e.g. `"smithfamily.org"`).
    pub custom_mail_domain: Option<String>,
    /// Optional upstream/provider ESMTP smart-host (`"host:port"`) for external internet recipients.
    pub outbound_smarthost_addr: Option<String>,
    /// Optional ESMTP `AUTH PLAIN` username for `outbound_smarthost_addr`.
    pub outbound_smarthost_user: Option<String>,
    /// Optional ESMTP `AUTH PLAIN` password for `outbound_smarthost_addr`.
    pub outbound_smarthost_password: Option<String>,
}

impl Default for MailRelayConfig {
    fn default() -> Self {
        let tok = random_array::<32>()
            .map(hex::encode)
            .unwrap_or_else(|_| "00".repeat(32));
        Self {
            mx_relay_token_hex: tok,
            custom_mail_domain: None,
            outbound_smarthost_addr: None,
            outbound_smarthost_user: None,
            outbound_smarthost_password: None,
        }
    }
}

/// Inbound `.eml` payload posted over the Cloud VLAN to `POST /v1/mail/mx-deliver` by an MX relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundMxDeliverRequest {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub raw_eml: String,
}

/// Summary of an inbound MX delivery into `#my-home`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundMxDeliverResponse {
    pub delivered_count: usize,
    pub recipients_delivered: Vec<String>,
}

/// Parsed summary of a hosted `.eml` email file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedEmailSummary {
    pub message_id: String,
    pub namespace: StorageNamespace,
    pub folder: String,
    pub key: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date_header: String,
    pub size_bytes: u64,
    pub preview: String,
}

/// Request payload to save or deliver a new `.eml` message into a private member mailbox or shared `family` mailbox.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoreEmailRequest {
    /// If `true`, stores into `family/mail/<folder>/...`; if `false` (default), stores into the
    /// authenticated member's private `users/<member_id>/mail/<folder>/...`!
    #[serde(default)]
    pub family_shared: bool,
    /// Target mail folder (`"inbox"`, `"sent"`, `"archive"`, `"receipts"`).
    #[serde(default = "default_inbox_folder")]
    pub folder: String,
    /// Optional raw RFC 5322 `.eml` text; if omitted, synthesized from `from`, `to`, `subject`, `body`.
    pub raw_eml: Option<String>,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
}

fn default_inbox_folder() -> String {
    "inbox".to_string()
}

/// Store an `.eml` email file into `UnifiedHomeStorage` (automatically indexed & snapshottable!).
pub async fn store_email_file(
    storage: &UnifiedHomeStorage,
    caller: &AuthenticatedMember,
    req: StoreEmailRequest,
) -> Result<HostedEmailSummary> {
    let folder = sanitize_mail_folder(&req.folder)?;
    let namespace = if req.family_shared {
        StorageNamespace::FamilyGlobal
    } else {
        StorageNamespace::MemberPrivate(caller.member_id.clone())
    };

    let now = unix_now();
    let rand_suffix = hex::encode(random_array::<6>()?);
    let msg_id = format!("{now}-{rand_suffix}");

    let eml_content = match req.raw_eml {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => {
            let from = if req.from.is_empty() {
                format!("{}@mail.home.arpa", caller.member_id)
            } else {
                req.from
            };
            let to = if req.to.is_empty() {
                format!("{}@mail.home.arpa", caller.member_id)
            } else {
                req.to
            };
            format!(
                "Message-ID: <{msg_id}@mail.home.arpa>\r\nDate: {now}\r\nFrom: {from}\r\nTo: {to}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
                req.subject, req.body
            )
        }
    };

    let key = format!("{folder}/{msg_id}.eml");
    let meta = storage
        .put_object(
            &caller.member_id,
            caller.role,
            namespace.clone(),
            "mail",
            &key,
            eml_content.as_bytes(),
            Some("message/rfc822"),
        )
        .await?;

    Ok(parse_eml_summary(
        &msg_id,
        namespace,
        &folder,
        &key,
        eml_content.as_bytes(),
        meta.size_bytes,
    ))
}

/// List `.eml` email files in `folder` for either the caller's isolated private mailbox or `family` shared mailbox.
pub async fn list_email_files(
    storage: &UnifiedHomeStorage,
    caller_member_id: &str,
    caller_role: FamilyRole,
    family_shared: bool,
    folder: &str,
) -> Result<Vec<HostedEmailSummary>> {
    let clean_folder = sanitize_mail_folder(folder)?;
    let namespace = if family_shared {
        StorageNamespace::FamilyGlobal
    } else {
        StorageNamespace::MemberPrivate(caller_member_id.to_string())
    };
    let prefix = format!("{clean_folder}/");
    let metas = storage
        .list_objects(caller_member_id, caller_role, &namespace, "mail", &prefix)
        .await?;

    let mut out = Vec::with_capacity(metas.len());
    for m in metas {
        if !m.key.ends_with(".eml") {
            continue;
        }
        let (_, raw) = storage
            .get_object(caller_member_id, caller_role, &namespace, "mail", &m.key)
            .await?;
        let msg_id = m
            .key
            .rsplit('/')
            .next()
            .unwrap_or(&m.key)
            .trim_end_matches(".eml");
        out.push(parse_eml_summary(
            msg_id,
            namespace.clone(),
            &clean_folder,
            &m.key,
            &raw,
            m.size_bytes,
        ));
    }
    Ok(out)
}

/// Read the raw `.eml` RFC 5322 bytes of a specific email message enforcing family-member isolation.
pub async fn read_raw_eml(
    storage: &UnifiedHomeStorage,
    caller_member_id: &str,
    caller_role: FamilyRole,
    family_shared: bool,
    folder: &str,
    message_id: &str,
) -> Result<Vec<u8>> {
    let clean_folder = sanitize_mail_folder(folder)?;
    let clean_id = message_id.trim().trim_end_matches(".eml");
    if clean_id.contains('/') || clean_id.contains("..") {
        return Err(HomeError::BadRequest("invalid email message_id".to_string()));
    }
    let namespace = if family_shared {
        StorageNamespace::FamilyGlobal
    } else {
        StorageNamespace::MemberPrivate(caller_member_id.to_string())
    };
    let key = format!("{clean_folder}/{clean_id}.eml");
    let (_, raw) = storage
        .get_object(caller_member_id, caller_role, &namespace, "mail", &key)
        .await?;
    Ok(raw)
}

// ============================================================================
// Plain-IP Cloud VLAN RFC 3501 IMAP4rev1 Server (`mail.home.arpa:143`)
// ============================================================================

/// Bind a plain-IP TCP IMAP4rev1 server (encrypted across remote networks by the VPN Cloud VLAN,
/// just like NFS) allowing stock iOS `Mail.app`, macOS `Mail.app`, and Thunderbird to access
/// the authenticated family member's `.eml` files (`INBOX`, `Sent`, `Archive`, and `Family`).
pub async fn spawn_imap_server(
    bind_addr: SocketAddr,
    accounts: Arc<HouseholdDirectory>,
    storage: Arc<UnifiedHomeStorage>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = Arc::clone(&accounts);
            let st = Arc::clone(&storage);
            tokio::spawn(async move {
                let _ = handle_imap_session(stream, acc, st).await;
            });
        }
    });
    Ok((local_addr, handle))
}

async fn handle_imap_session(
    stream: TcpStream,
    accounts: Arc<HouseholdDirectory>,
    storage: Arc<UnifiedHomeStorage>,
) -> std::io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(b"* OK [CAPABILITY IMAP4rev1] OpenH2C Home Mail Vault Ready\r\n")
        .await?;

    let mut lines = BufReader::new(reader).lines();
    let mut authed: Option<AuthenticatedMember> = None;
    let mut selected_mailbox: Option<(bool, String)> = None; // (is_family_shared, folder)

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ' ');
        let Some(tag) = parts.next() else {
            continue;
        };
        let Some(cmd_raw) = parts.next() else {
            continue;
        };
        let args = parts.next().unwrap_or("").trim();
        let cmd = cmd_raw.to_ascii_uppercase();

        match cmd.as_str() {
            "CAPABILITY" => {
                writer.write_all(b"* CAPABILITY IMAP4rev1\r\n").await?;
                writer
                    .write_all(format!("{tag} OK CAPABILITY completed\r\n").as_bytes())
                    .await?;
            }
            "NOOP" => {
                writer
                    .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
                    .await?;
            }
            "LOGOUT" => {
                writer
                    .write_all(b"* BYE OpenH2C Home Mail Vault logging out\r\n")
                    .await?;
                writer
                    .write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes())
                    .await?;
                break;
            }
            "LOGIN" => {
                let login_tokens: Vec<&str> = args.split_whitespace().collect();
                if login_tokens.len() < 2 {
                    writer
                        .write_all(format!("{tag} BAD LOGIN expects username and password\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let user = login_tokens[0]
                    .trim_matches('"')
                    .split('@')
                    .next()
                    .unwrap_or("");
                let pass = login_tokens[1].trim_matches('"');
                match accounts.verify_password(user, pass).await {
                    Ok(member) => {
                        authed = Some(member);
                        writer
                            .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                            .await?;
                    }
                    Err(_) => {
                        writer
                            .write_all(format!("{tag} NO LOGIN authentication failed\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "LIST" | "LSUB" => {
                let Some(member) = &authed else {
                    writer
                        .write_all(format!("{tag} NO Authenticate first\r\n").as_bytes())
                        .await?;
                    continue;
                };
                writer
                    .write_all(b"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n")
                    .await?;
                writer
                    .write_all(b"* LIST (\\HasNoChildren) \"/\" \"Sent\"\r\n")
                    .await?;
                writer
                    .write_all(b"* LIST (\\HasNoChildren) \"/\" \"Archive\"\r\n")
                    .await?;
                if member.role.can_read_family_collection("mail") {
                    writer
                        .write_all(b"* LIST (\\HasNoChildren) \"/\" \"Family\"\r\n")
                        .await?;
                }
                writer
                    .write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "SELECT" | "EXAMINE" => {
                let Some(member) = &authed else {
                    writer
                        .write_all(format!("{tag} NO Authenticate first\r\n").as_bytes())
                        .await?;
                    continue;
                };
                let box_name = args.trim_matches('"');
                let (is_family, folder) = if box_name.eq_ignore_ascii_case("Family") {
                    (true, "inbox".to_string())
                } else {
                    (false, box_name.to_ascii_lowercase())
                };
                match list_email_files(&storage, &member.member_id, member.role, is_family, &folder)
                    .await
                {
                    Ok(msgs) => {
                        selected_mailbox = Some((is_family, folder));
                        writer
                            .write_all(format!("* {} EXISTS\r\n", msgs.len()).as_bytes())
                            .await?;
                        writer.write_all(b"* 0 RECENT\r\n").await?;
                        writer
                            .write_all(b"* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n")
                            .await?;
                        writer
                            .write_all(format!("{tag} OK [READ-WRITE] {cmd} completed\r\n").as_bytes())
                            .await?;
                    }
                    Err(_) => {
                        writer
                            .write_all(format!("{tag} NO Mailbox access denied\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "FETCH" => {
                let (Some(member), Some((is_family, folder))) = (&authed, &selected_mailbox) else {
                    writer
                        .write_all(format!("{tag} NO Select a mailbox first\r\n").as_bytes())
                        .await?;
                    continue;
                };
                let seq_str = args.split_whitespace().next().unwrap_or("1");
                let seq_num: usize = seq_str.parse().unwrap_or(1);
                let Ok(msgs) =
                    list_email_files(&storage, &member.member_id, member.role, *is_family, folder)
                        .await
                else {
                    writer
                        .write_all(format!("{tag} NO FETCH failed\r\n").as_bytes())
                        .await?;
                    continue;
                };
                if seq_num == 0 || seq_num > msgs.len() {
                    writer
                        .write_all(format!("{tag} BAD Invalid message sequence number\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let target_msg = &msgs[seq_num - 1];
                let ns = if *is_family {
                    StorageNamespace::FamilyGlobal
                } else {
                    StorageNamespace::MemberPrivate(member.member_id.clone())
                };
                if let Ok((_, raw_eml)) = storage
                    .get_object(&member.member_id, member.role, &ns, "mail", &target_msg.key)
                    .await
                {
                    writer
                        .write_all(
                            format!("* {seq_num} FETCH (BODY[] {{{}}}\r\n", raw_eml.len())
                                .as_bytes(),
                        )
                        .await?;
                    writer.write_all(&raw_eml).await?;
                    writer.write_all(b")\r\n").await?;
                    writer
                        .write_all(format!("{tag} OK FETCH completed\r\n").as_bytes())
                        .await?;
                } else {
                    writer
                        .write_all(format!("{tag} NO Message missing\r\n").as_bytes())
                        .await?;
                }
            }
            "CLOSE" => {
                selected_mailbox = None;
                writer
                    .write_all(format!("{tag} OK CLOSE completed\r\n").as_bytes())
                    .await?;
            }
            _ => {
                writer
                    .write_all(format!("{tag} BAD Unsupported command\r\n").as_bytes())
                    .await?;
            }
        }
    }
    Ok(())
}

fn sanitize_mail_folder(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 32
        || !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(HomeError::BadRequest(format!(
            "invalid mail folder `{raw}`"
        )));
    }
    Ok(lower)
}

fn parse_eml_summary(
    msg_id: &str,
    namespace: StorageNamespace,
    folder: &str,
    key: &str,
    raw: &[u8],
    size_bytes: u64,
) -> HostedEmailSummary {
    let text = String::from_utf8_lossy(raw);
    let (header_block, body_block) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((&text, ""));

    let mut from = String::new();
    let mut to = String::new();
    let mut subject = String::new();
    let mut date_header = String::new();

    for line in header_block.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            match kl.as_str() {
                "from" => from = vt,
                "to" => to = vt,
                "subject" => subject = vt,
                "date" => date_header = vt,
                _ => {}
            }
        }
    }

    let preview: String = body_block.trim().chars().take(120).collect();
    HostedEmailSummary {
        message_id: msg_id.to_string(),
        namespace,
        folder: folder.to_string(),
        key: key.to_string(),
        from,
        to,
        subject,
        date_header,
        size_bytes,
        preview,
    }
}

// ============================================================================
// Gap 4: Inbound MX-to-Cloud-VLAN Delivery + Plain-IP ESMTP Submission (:9587)
//        + Outbound Smart-Host Relay
// ============================================================================

fn extract_local_part(addr: &str) -> String {
    let trimmed = addr
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    trimmed
        .split('@')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase()
}

fn is_home_domain_recipient(addr: &str, custom_domain: Option<&str>) -> bool {
    let trimmed = addr
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase();
    let Some((_, dom)) = trimmed.split_once('@') else {
        return true;
    };
    if dom == "home.arpa"
        || dom.ends_with(".home.arpa")
        || dom.starts_with('#')
        || dom.ends_with(".h2c")
    {
        return true;
    }
    if let Some(cd) = custom_domain
        && !cd.trim().is_empty()
        && dom == cd.trim().to_ascii_lowercase()
    {
        return true;
    }
    false
}

/// Verify `X-H2C-Mx-Relay-Token` and deliver an inbound internet `.eml` message over the Cloud VLAN
/// into the matching family member inbox (`users/<member>/mail/inbox/`) or `family/mail/inbox/`.
pub async fn deliver_inbound_mx_email(
    storage: &UnifiedHomeStorage,
    accounts: &HouseholdDirectory,
    firewall: &HomeFeatureFirewall,
    relay_cfg: &MailRelayConfig,
    provided_token: &str,
    req: InboundMxDeliverRequest,
) -> Result<InboundMxDeliverResponse> {
    if !firewall
        .is_feature_open(HomeFeatureService::MailVault)
        .await
    {
        return Err(HomeError::Forbidden(
            "firewall default-deny: MailVault is disabled".to_string(),
        ));
    }

    let expected_bytes = relay_cfg.mx_relay_token_hex.trim().as_bytes();
    let actual_bytes = provided_token.trim().as_bytes();
    let ok = expected_bytes.len() == actual_bytes.len()
        && expected_bytes.ct_eq(actual_bytes).unwrap_u8() == 1;
    if !ok {
        let _ = accounts
            .record_audit("mx-relay", "mail", "inbound-mx", "INVALID_TOKEN", false)
            .await;
        return Err(HomeError::Unauthorized(
            "invalid X-H2C-Mx-Relay-Token".to_string(),
        ));
    }

    if req.rcpt_to.is_empty() {
        return Err(HomeError::BadRequest(
            "inbound MX delivery requires at least one RCPT TO address".to_string(),
        ));
    }

    let now = unix_now();
    let mut delivered = Vec::new();
    for rcpt in &req.rcpt_to {
        let local = extract_local_part(rcpt);
        let rand_hex = hex::encode(random_array::<6>()?);
        let key = format!("inbox/{now}-{rand_hex}.eml");
        if local == "family" || local == "household" {
            storage
                .put_object(
                    "mx-relay",
                    FamilyRole::ParentAdmin,
                    StorageNamespace::FamilyGlobal,
                    "mail",
                    &key,
                    req.raw_eml.as_bytes(),
                    Some("message/rfc822"),
                )
                .await?;
            delivered.push("family".to_string());
        } else if let Some(member) = accounts.get_member(&local).await {
            storage
                .put_object(
                    &member.member_id,
                    member.role,
                    StorageNamespace::MemberPrivate(member.member_id.clone()),
                    "mail",
                    &key,
                    req.raw_eml.as_bytes(),
                    Some("message/rfc822"),
                )
                .await?;
            delivered.push(member.member_id);
        }
    }

    if delivered.is_empty() {
        return Err(HomeError::NotFound(
            "no matching enrolled family mailbox for RCPT TO".to_string(),
        ));
    }

    accounts
        .record_audit(
            "mx-relay",
            "mail",
            &delivered.join(","),
            "INBOUND_MX_DELIVER",
            true,
        )
        .await;

    Ok(InboundMxDeliverResponse {
        delivered_count: delivered.len(),
        recipients_delivered: delivered,
    })
}

/// Relay an outbound RFC 5322 `.eml` message to an upstream ESMTP smart-host (`host:port`).
pub async fn send_smtp_via_smarthost(
    smarthost_addr: &str,
    auth_user: Option<&str>,
    auth_pass: Option<&str>,
    mail_from: &str,
    rcpt_to: &[String],
    raw_eml: &str,
) -> Result<()> {
    let stream = TcpStream::connect(smarthost_addr)
        .await
        .map_err(|e| HomeError::Io(format!("connect outbound SMTP smarthost failed: {e}")))?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    read_smtp_expect(&mut reader, "220").await?;
    w.write_all(b"EHLO mail.home.arpa\r\n").await?;
    read_smtp_expect(&mut reader, "250").await?;

    if let (Some(u), Some(p)) = (auth_user, auth_pass)
        && !u.is_empty()
    {
        let mut plain_buf = Vec::new();
        plain_buf.push(0);
        plain_buf.extend_from_slice(u.as_bytes());
        plain_buf.push(0);
        plain_buf.extend_from_slice(p.as_bytes());
        let b64 = BASE64_STANDARD.encode(&plain_buf);
        w.write_all(format!("AUTH PLAIN {b64}\r\n").as_bytes())
            .await?;
        read_smtp_expect(&mut reader, "235").await?;
    }

    let clean_from = mail_from.trim().trim_matches(['<', '>']);
    w.write_all(format!("MAIL FROM:<{clean_from}>\r\n").as_bytes())
        .await?;
    read_smtp_expect(&mut reader, "250").await?;

    for rcpt in rcpt_to {
        let clean_rcpt = rcpt.trim().trim_matches(['<', '>']);
        w.write_all(format!("RCPT TO:<{clean_rcpt}>\r\n").as_bytes())
            .await?;
        read_smtp_expect(&mut reader, "250").await?;
    }

    w.write_all(b"DATA\r\n").await?;
    read_smtp_expect(&mut reader, "354").await?;

    // RFC 5321 dot-stuffing
    for line in raw_eml.lines() {
        let clean_line = line.trim_end_matches('\r');
        if clean_line.starts_with('.') {
            w.write_all(b".").await?;
        }
        w.write_all(clean_line.as_bytes()).await?;
        w.write_all(b"\r\n").await?;
    }
    w.write_all(b".\r\n").await?;
    read_smtp_expect(&mut reader, "250").await?;
    let _ = w.write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn read_smtp_expect(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    expected_prefix: &str,
) -> Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Err(HomeError::Io(
                "unexpected EOF from SMTP smarthost".to_string(),
            ));
        }
        if !line.starts_with(expected_prefix) {
            return Err(HomeError::Io(format!(
                "SMTP smarthost rejected command (expected {expected_prefix}): {}",
                line.trim()
            )));
        }
        // Multi-line SMTP replies have '-' at index 3 (e.g. `250-AUTH`), final line has ' ' or CRLF.
        if line.as_bytes().get(3).copied() != Some(b'-') {
            return Ok(());
        }
    }
}

/// Spawn the plain-IP Cloud VLAN **RFC 5321 / RFC 4954 ESMTP Submission Server** (default `:9587`),
/// gated by [`HomeFeatureFirewall`] (`MailVault`) so Apple Mail / Thunderbird can send intra-family
/// AND external outbound email directly through `#my-home`!
pub async fn spawn_smtp_submission_server(
    bind_addr: SocketAddr,
    storage: Arc<UnifiedHomeStorage>,
    accounts: Arc<HouseholdDirectory>,
    firewall: Arc<HomeFeatureFirewall>,
    relay_cfg: Arc<tokio::sync::RwLock<MailRelayConfig>>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            if !firewall
                .is_feature_open(HomeFeatureService::MailVault)
                .await
            {
                drop(stream);
                continue;
            }
            let st = Arc::clone(&storage);
            let ac = Arc::clone(&accounts);
            let rc = Arc::clone(&relay_cfg);
            tokio::spawn(async move {
                let _ = serve_smtp_submission_session(stream, st, ac, rc).await;
            });
        }
    });

    Ok((local_addr, handle))
}

async fn serve_smtp_submission_session(
    stream: TcpStream,
    storage: Arc<UnifiedHomeStorage>,
    accounts: Arc<HouseholdDirectory>,
    relay_cfg: Arc<tokio::sync::RwLock<MailRelayConfig>>,
) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(b"220 mail.home.arpa ESMTP OpenH2C Home Mail Submission Ready\r\n")
        .await?;

    let mut authed: Option<AuthenticatedMember> = None;
    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            w.write_all(
                b"250-mail.home.arpa Hello Cloud VLAN Peer\r\n\
                  250-AUTH PLAIN\r\n\
                  250-SIZE 26214400\r\n\
                  250 8BITMIME\r\n",
            )
            .await?;
        } else if upper.starts_with("AUTH PLAIN") {
            let b64_part = trimmed["AUTH PLAIN".len()..].trim();
            let b64_str = if b64_part.is_empty() {
                w.write_all(b"334 \r\n").await?;
                let mut resp = String::new();
                reader.read_line(&mut resp).await?;
                resp.trim().to_string()
            } else {
                b64_part.to_string()
            };

            let Ok(decoded) = BASE64_STANDARD.decode(b64_str.as_bytes()) else {
                w.write_all(b"535 5.7.8 Invalid Base64 AUTH PLAIN\r\n")
                    .await?;
                continue;
            };
            let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
            let (user_b, pass_b) = match parts.as_slice() {
                [_, u, p] => (*u, *p),
                [u, p] => (*u, *p),
                _ => {
                    w.write_all(b"535 5.7.8 Malformed SASL PLAIN payload\r\n")
                        .await?;
                    continue;
                }
            };
            let user = extract_local_part(&String::from_utf8_lossy(user_b));
            let pass = String::from_utf8_lossy(pass_b);
            match accounts.verify_password(&user, &pass).await {
                Ok(m) => {
                    authed = Some(m);
                    w.write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await?;
                }
                Err(_) => {
                    w.write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                        .await?;
                }
            }
        } else if upper.starts_with("MAIL FROM:") {
            if authed.is_none() {
                w.write_all(b"530 5.7.0 Authentication required\r\n")
                    .await?;
                continue;
            }
            mail_from = Some(trimmed["MAIL FROM:".len()..].trim().to_string());
            rcpt_to.clear();
            w.write_all(b"250 2.1.0 Sender OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            if authed.is_none() || mail_from.is_none() {
                w.write_all(b"503 5.5.1 Need AUTH and MAIL FROM first\r\n")
                    .await?;
                continue;
            }
            let addr = trimmed["RCPT TO:".len()..].trim().to_string();
            rcpt_to.push(addr);
            w.write_all(b"250 2.1.5 Recipient OK\r\n").await?;
        } else if upper == "DATA" {
            let Some(ref caller) = authed else {
                w.write_all(b"530 5.7.0 Authentication required\r\n")
                    .await?;
                continue;
            };
            if rcpt_to.is_empty() {
                w.write_all(b"503 5.5.1 Need RCPT TO before DATA\r\n")
                    .await?;
                continue;
            }
            w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;

            let mut eml_buf = String::new();
            let mut data_line = String::new();
            loop {
                data_line.clear();
                let dn = reader.read_line(&mut data_line).await?;
                if dn == 0 {
                    return Ok(());
                }
                let stripped = data_line.trim_end_matches(['\r', '\n']);
                if stripped == "." {
                    break;
                }
                let unstuffed = stripped.strip_prefix('.').unwrap_or(stripped);
                eml_buf.push_str(unstuffed);
                eml_buf.push_str("\r\n");
            }

            // 1. Archive copy in sender's `sent` folder
            let _ = store_email_file(
                &storage,
                caller,
                StoreEmailRequest {
                    family_shared: false,
                    folder: "sent".to_string(),
                    raw_eml: Some(eml_buf.clone()),
                    from: mail_from.clone().unwrap_or_default(),
                    to: rcpt_to.join(", "),
                    subject: String::new(),
                    body: String::new(),
                },
            )
            .await;

            // 2. Deliver locally to family/member mailboxes OR relay externally via smarthost!
            let cfg_snap = relay_cfg.read().await.clone();
            let mut external_rcpts = Vec::new();
            let now = unix_now();

            for rcpt in &rcpt_to {
                if is_home_domain_recipient(rcpt, cfg_snap.custom_mail_domain.as_deref()) {
                    let local = extract_local_part(rcpt);
                    let rand_hex = hex::encode(random_array::<6>()?);
                    let key = format!("inbox/{now}-{rand_hex}.eml");
                    if local == "family" || local == "household" {
                        let _ = storage
                            .put_object(
                                &caller.member_id,
                                FamilyRole::ParentAdmin,
                                StorageNamespace::FamilyGlobal,
                                "mail",
                                &key,
                                eml_buf.as_bytes(),
                                Some("message/rfc822"),
                            )
                            .await;
                    } else if let Some(target_m) = accounts.get_member(&local).await {
                        let _ = storage
                            .put_object(
                                &target_m.member_id,
                                target_m.role,
                                StorageNamespace::MemberPrivate(target_m.member_id.clone()),
                                "mail",
                                &key,
                                eml_buf.as_bytes(),
                                Some("message/rfc822"),
                            )
                            .await;
                    }
                } else {
                    external_rcpts.push(rcpt.clone());
                }
            }

            if !external_rcpts.is_empty() {
                if let Some(ref smarthost) = cfg_snap.outbound_smarthost_addr
                    && !smarthost.trim().is_empty()
                {
                    if let Err(e) = send_smtp_via_smarthost(
                        smarthost,
                        cfg_snap.outbound_smarthost_user.as_deref(),
                        cfg_snap.outbound_smarthost_password.as_deref(),
                        mail_from.as_deref().unwrap_or(""),
                        &external_rcpts,
                        &eml_buf,
                    )
                    .await
                    {
                        w.write_all(
                            format!("451 4.4.1 Outbound smarthost relay error: {e}\r\n").as_bytes(),
                        )
                        .await?;
                        continue;
                    }
                } else {
                    // Queue in sender's `outbox` collection for later smart-host drain
                    let rand_hex = hex::encode(random_array::<6>()?);
                    let _ = storage
                        .put_object(
                            &caller.member_id,
                            caller.role,
                            StorageNamespace::MemberPrivate(caller.member_id.clone()),
                            "mail",
                            &format!("outbox/{now}-{rand_hex}.eml"),
                            eml_buf.as_bytes(),
                            Some("message/rfc822"),
                        )
                        .await;
                }
            }

            mail_from = None;
            rcpt_to.clear();
            w.write_all(b"250 2.0.0 Message accepted for delivery\r\n")
                .await?;
        } else if upper == "RSET" {
            mail_from = None;
            rcpt_to.clear();
            w.write_all(b"250 2.0.0 Reset OK\r\n").await?;
        } else if upper == "NOOP" {
            w.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper == "QUIT" {
            w.write_all(b"221 2.0.0 Bye\r\n").await?;
            break;
        } else {
            w.write_all(b"502 5.5.2 Command not implemented\r\n")
                .await?;
        }
    }
    Ok(())
}
