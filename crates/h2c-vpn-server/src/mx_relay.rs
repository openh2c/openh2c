//! VPN Provider POP Inbound MX-to-Cloud-VLAN Email Relay (`mx_relay.rs`).
//!
//! Solves residential ISP TCP port-25 blocking: the VPN provider POP accepts public inbound RFC 5321
//! SMTP (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`) for opted-in homes and forwards the raw
//! `.eml` envelope + `X-H2C-Mx-Relay-Token` over the encrypted Cloud VLAN to `#my-home`'s
//! `h2c-homed` (`POST http://<home_vlan_ip>:9000/v1/mail/mx-deliver`).

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};

use crate::error::{PluginError, Result};

/// Routing table entry mapping an opted-in email domain (e.g. `"smithfamily.org"` or `"my-home.h2c"`)
/// to `#my-home`'s Cloud VLAN HTTP endpoint and `X-H2C-Mx-Relay-Token`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MxCloudVlanRoute {
    pub mail_domain: String,
    /// Cloud VLAN base URL of `h2c-homed`, e.g. `"http://10.200.42.1:9000"`.
    pub home_vlan_http_url: String,
    /// Homeowner-issued `X-H2C-Mx-Relay-Token` authorizing inbound MX deliveries.
    pub mx_relay_token_hex: String,
}

#[derive(Serialize)]
struct MxDeliverJsonPayload {
    mail_from: String,
    rcpt_to: Vec<String>,
    raw_eml: String,
}

/// Thread-safe Inbound MX-to-Cloud-VLAN SMTP Relay Server running on a VPN Provider POP.
#[derive(Default)]
pub struct PopMxInboundRelay {
    routes: RwLock<HashMap<String, MxCloudVlanRoute>>,
}

impl PopMxInboundRelay {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register or update an opted-in home domain route.
    pub async fn register_domain_route(&self, route: MxCloudVlanRoute) {
        self.routes
            .write()
            .await
            .insert(route.mail_domain.trim().to_ascii_lowercase(), route);
    }

    /// Spawn the RFC 5321 Inbound MX SMTP listener (e.g. `0.0.0.0:25` on a VPN POP).
    pub async fn spawn_listener(
        self: Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| PluginError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| PluginError::Io(e.to_string()))?;

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let relay = Arc::clone(&self);
                tokio::spawn(async move {
                    let _ = relay.handle_inbound_mx_session(stream).await;
                });
            }
        });

        Ok((local_addr, handle))
    }

    async fn handle_inbound_mx_session(&self, stream: TcpStream) -> Result<()> {
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        w.write_all(b"220 mx.pop.openh2c.org ESMTP OpenH2C Cloud VLAN MX Relay\r\n")
            .await
            .map_err(|e| PluginError::Io(e.to_string()))?;

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| PluginError::Io(e.to_string()))?;

        let mut mail_from: Option<String> = None;
        let mut rcpt_by_domain: HashMap<String, Vec<String>> = HashMap::new();
        let mut line = String::new();

        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| PluginError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let upper = trimmed.to_ascii_uppercase();

            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                w.write_all(b"250-mx.pop.openh2c.org\r\n250-SIZE 26214400\r\n250 8BITMIME\r\n")
                    .await
                    .map_err(|e| PluginError::Io(e.to_string()))?;
            } else if upper.starts_with("MAIL FROM:") {
                mail_from = Some(trimmed["MAIL FROM:".len()..].trim().to_string());
                rcpt_by_domain.clear();
                w.write_all(b"250 2.1.0 Sender OK\r\n")
                    .await
                    .map_err(|e| PluginError::Io(e.to_string()))?;
            } else if upper.starts_with("RCPT TO:") {
                if mail_from.is_none() {
                    w.write_all(b"503 5.5.1 Need MAIL FROM first\r\n")
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                    continue;
                }
                let raw_rcpt = trimmed["RCPT TO:".len()..].trim();
                let clean = raw_rcpt.trim_matches(['<', '>']).trim();
                let Some((_, dom)) = clean.split_once('@') else {
                    w.write_all(b"550 5.1.1 Invalid recipient domain\r\n")
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                    continue;
                };
                let dom_lower = dom.to_ascii_lowercase();
                if !self.routes.read().await.contains_key(&dom_lower) {
                    w.write_all(b"550 5.1.2 Domain not opted-in on this H2C MX POP\r\n")
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                    continue;
                }
                rcpt_by_domain
                    .entry(dom_lower)
                    .or_default()
                    .push(clean.to_string());
                w.write_all(b"250 2.1.5 Recipient routed via Cloud VLAN\r\n")
                    .await
                    .map_err(|e| PluginError::Io(e.to_string()))?;
            } else if upper == "DATA" {
                if rcpt_by_domain.is_empty() {
                    w.write_all(b"503 5.5.1 Need RCPT TO first\r\n")
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                    continue;
                }
                w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .map_err(|e| PluginError::Io(e.to_string()))?;

                let mut eml_buf = String::new();
                let mut dline = String::new();
                loop {
                    dline.clear();
                    let dn = reader
                        .read_line(&mut dline)
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                    if dn == 0 {
                        return Ok(());
                    }
                    let stripped = dline.trim_end_matches(['\r', '\n']);
                    if stripped == "." {
                        break;
                    }
                    eml_buf.push_str(stripped.strip_prefix('.').unwrap_or(stripped));
                    eml_buf.push_str("\r\n");
                }

                let mut all_forwarded = true;
                for (dom, rcpts) in &rcpt_by_domain {
                    let Some(route) = self.routes.read().await.get(dom).cloned() else {
                        all_forwarded = false;
                        continue;
                    };
                    let url = format!(
                        "{}/v1/mail/mx-deliver",
                        route.home_vlan_http_url.trim_end_matches('/')
                    );
                    let resp = http
                        .post(url)
                        .header("x-h2c-mx-relay-token", &route.mx_relay_token_hex)
                        .json(&MxDeliverJsonPayload {
                            mail_from: mail_from.clone().unwrap_or_default(),
                            rcpt_to: rcpts.clone(),
                            raw_eml: eml_buf.clone(),
                        })
                        .send()
                        .await;
                    match resp {
                        Ok(r) if r.status().is_success() => {}
                        _ => all_forwarded = false,
                    }
                }

                mail_from = None;
                rcpt_by_domain.clear();
                if all_forwarded {
                    w.write_all(b"250 2.0.0 Delivered into Home Cloud VLAN MailVault\r\n")
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                } else {
                    w.write_all(b"451 4.4.1 Home MailVault rejected or unreachable\r\n")
                        .await
                        .map_err(|e| PluginError::Io(e.to_string()))?;
                }
            } else if upper == "QUIT" {
                w.write_all(b"221 2.0.0 Bye\r\n")
                    .await
                    .map_err(|e| PluginError::Io(e.to_string()))?;
                break;
            } else {
                w.write_all(b"250 OK\r\n")
                    .await
                    .map_err(|e| PluginError::Io(e.to_string()))?;
            }
        }
        Ok(())
    }
}
