//! 1-Tap Per-Family-Member Device Configuration Generators (`provisioning.rs`):
//! - **Apple iOS / macOS `.mobileconfig` XML Profile:** Bundles in **one tap**:
//!   1. Stock **Always-On IKEv2 VPN** (`com.apple.vpn.managed`) connecting to the user's H2C VPN provider,
//!   2. **`OpenH2C Global Root CA` (`ca.openh2c.org`) + `#my-home` Per-Home Local CA** (`com.apple.security.root`),
//!   3. **Split-Horizon DNS for `home.arpa`** (`com.apple.dnsSettings.managed`) so `s3.home.arpa`,
//!      `files.home.arpa`, `nfs.home.arpa`, `db.home.arpa`, `mail.home.arpa`, and `rdp.home.arpa`
//!      resolve automatically across 5G and home Wi-Fi, and
//!   4. **Isolated Family Member IMAP Mail Account** (`com.apple.mail.managed` for `<member>@mail.home.arpa`).
//! - **Android / Desktop Onboarding Bundle (`android-bundle.json`):** Provides per-member S3 `SigV4`
//!   photo/file sync credentials, WebDAV URLs, plain-IP NFS mount commands, IMAP settings, and CA PEMs.

use std::net::IpAddr;

use base64::prelude::*;
use h2c_core::{H2cDomain, HomeArpaEndpoints, VlanId};
use serde::{Deserialize, Serialize};

use crate::{accounts::EnrolledFamilyMember, firewall::FeaturePortMap};

/// VPN & Home CA parameters injected into 1-tap family device profiles.
#[derive(Clone, Debug)]
pub struct DeviceProvisioningParams {
    pub home_domain: H2cDomain,
    pub vlan_id: VlanId,
    pub vpn_server_host: String,
    pub home_dns_server_ip: IpAddr,
    pub openh2c_root_ca_der: Option<Vec<u8>>,
    pub home_local_ca_der: Vec<u8>,
    pub home_local_ca_pem: String,
    pub openh2c_root_ca_pem: Option<String>,
    pub ports: FeaturePortMap,
}

/// Complete 1-tap Android / Cross-Platform JSON onboarding bundle for a specific family member.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossPlatformOnboardingBundle {
    pub member_id: String,
    pub display_name: String,
    pub home_domain: String,
    pub vpn_ikev2_server: String,
    pub home_dns_server: String,
    pub endpoints: HomeArpaEndpoints,
    pub s3_object_storage: S3ClientConfigBlock,
    pub webdav_file_browser_url: String,
    pub plain_ip_nfs_mount_cmd: String,
    pub imap_mail: ImapClientConfigBlock,
    pub home_local_ca_pem: String,
    pub openh2c_root_ca_pem: Option<String>,
}

/// S3 client parameters for iOS/Android photo backup & desktop S3 tools.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct S3ClientConfigBlock {
    pub https_local_endpoint: String,
    pub https_global_ca_endpoint: String,
    pub h2cs_native_endpoint: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub private_buckets: Vec<String>,
    pub shared_family_buckets: Vec<String>,
}

/// Plain-IP Cloud VLAN IMAP configuration for a family member's `.eml` mail vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImapClientConfigBlock {
    pub imap_host: String,
    pub imap_port: u16,
    pub email_address: String,
    pub username: String,
    pub password: String,
    pub encryption: String,
}

/// Render a 1-tap Apple iOS / iPadOS / macOS `.mobileconfig` XML Configuration Profile tailored
/// to `member` (`ryan`, `alice`, `leo`, etc.).
#[must_use]
pub fn generate_apple_mobileconfig(
    params: &DeviceProvisioningParams,
    member: &EnrolledFamilyMember,
) -> String {
    let local_ca_b64 = BASE64_STANDARD.encode(&params.home_local_ca_der);
    let vlan_short = &params.vlan_id.to_string()[..12];
    let member_id = &member.member_id;
    let ike_remote_id = &params.vpn_server_host;
    let dns_ip = params.home_dns_server_ip;
    let imap_port = params.ports.mail_imap_port;

    let global_ca_payload = if let Some(der) = &params.openh2c_root_ca_der {
        let global_b64 = BASE64_STANDARD.encode(der);
        format!(
            "        <dict>\n\
             \t\t\t<key>PayloadType</key>\n\
             \t\t\t<string>com.apple.security.root</string>\n\
             \t\t\t<key>PayloadVersion</key>\n\
             \t\t\t<integer>1</integer>\n\
             \t\t\t<key>PayloadIdentifier</key>\n\
             \t\t\t<string>org.openh2c.ca.global.{vlan_short}</string>\n\
             \t\t\t<key>PayloadUUID</key>\n\
             \t\t\t<string>00000000-0000-4000-8000-{vlan_short}</string>\n\
             \t\t\t<key>PayloadDisplayName</key>\n\
             \t\t\t<string>OpenH2C Global Root CA</string>\n\
             \t\t\t<key>PayloadContent</key>\n\
             \t\t\t<data>{global_b64}</data>\n\
             \t\t</dict>\n"
        )
    } else {
        String::new()
    };

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>PayloadDisplayName</key>\n\
         \t<string>OpenH2C Home Cloud ({} - {})</string>\n\
         \t<key>PayloadIdentifier</key>\n\
         \t<string>org.openh2c.profile.{vlan_short}.{member_id}</string>\n\
         \t<key>PayloadType</key>\n\
         \t<string>Configuration</string>\n\
         \t<key>PayloadUUID</key>\n\
         \t<string>11111111-2222-4000-8000-{vlan_short}</string>\n\
         \t<key>PayloadVersion</key>\n\
         \t<integer>1</integer>\n\
         \t<key>PayloadContent</key>\n\
         \t<array>\n\
         {global_ca_payload}\
         \t\t<dict>\n\
         \t\t\t<key>PayloadType</key>\n\
         \t\t\t<string>com.apple.security.root</string>\n\
         \t\t\t<key>PayloadVersion</key>\n\
         \t\t\t<integer>1</integer>\n\
         \t\t\t<key>PayloadIdentifier</key>\n\
         \t\t\t<string>org.openh2c.ca.local.{vlan_short}</string>\n\
         \t\t\t<key>PayloadUUID</key>\n\
         \t\t\t<string>22222222-3333-4000-8000-{vlan_short}</string>\n\
         \t\t\t<key>PayloadDisplayName</key>\n\
         \t\t\t<string>OpenH2C Per-Home Local CA (home.arpa)</string>\n\
         \t\t\t<key>PayloadContent</key>\n\
         \t\t\t<data>{local_ca_b64}</data>\n\
         \t\t</dict>\n\
         \t\t<dict>\n\
         \t\t\t<key>PayloadType</key>\n\
         \t\t\t<string>com.apple.vpn.managed</string>\n\
         \t\t\t<key>PayloadVersion</key>\n\
         \t\t\t<integer>1</integer>\n\
         \t\t\t<key>PayloadIdentifier</key>\n\
         \t\t\t<string>org.openh2c.vpn.{vlan_short}.{member_id}</string>\n\
         \t\t\t<key>PayloadUUID</key>\n\
         \t\t\t<string>33333333-4444-4000-8000-{vlan_short}</string>\n\
         \t\t\t<key>UserDefinedName</key>\n\
         \t\t\t<string>OpenH2C Cloud VLAN ({})</string>\n\
         \t\t\t<key>VPNType</key>\n\
         \t\t\t<string>IKEv2</string>\n\
         \t\t\t<key>IKEv2</key>\n\
         \t\t\t<dict>\n\
         \t\t\t\t<key>RemoteAddress</key>\n\
         \t\t\t\t<string>{ike_remote_id}</string>\n\
         \t\t\t\t<key>LocalIdentifier</key>\n\
         \t\t\t\t<string>{member_id}@{vlan_short}.h2c</string>\n\
         \t\t\t\t<key>RemoteIdentifier</key>\n\
         \t\t\t\t<string>{ike_remote_id}</string>\n\
         \t\t\t</dict>\n\
         \t\t</dict>\n\
         \t\t<dict>\n\
         \t\t\t<key>PayloadType</key>\n\
         \t\t\t<string>com.apple.dnsSettings.managed</string>\n\
         \t\t\t<key>PayloadVersion</key>\n\
         \t\t\t<integer>1</integer>\n\
         \t\t\t<key>PayloadIdentifier</key>\n\
         \t\t\t<string>org.openh2c.dns.{vlan_short}</string>\n\
         \t\t\t<key>PayloadUUID</key>\n\
         \t\t\t<string>44444444-5555-4000-8000-{vlan_short}</string>\n\
         \t\t\t<key>DNSSettings</key>\n\
         \t\t\t<dict>\n\
         \t\t\t\t<key>DNSProtocol</key>\n\
         \t\t\t\t<string>Cleartext</string>\n\
         \t\t\t\t<key>ServerAddresses</key>\n\
         \t\t\t\t<array>\n\
         \t\t\t\t\t<string>{dns_ip}</string>\n\
         \t\t\t\t</array>\n\
         \t\t\t\t<key>SupplementalMatchDomains</key>\n\
         \t\t\t\t<array>\n\
         \t\t\t\t\t<string>home.arpa</string>\n\
         \t\t\t\t</array>\n\
         \t\t\t</dict>\n\
         \t\t</dict>\n\
         \t\t<dict>\n\
         \t\t\t<key>PayloadType</key>\n\
         \t\t\t<string>com.apple.mail.managed</string>\n\
         \t\t\t<key>PayloadVersion</key>\n\
         \t\t\t<integer>1</integer>\n\
         \t\t\t<key>PayloadIdentifier</key>\n\
         \t\t\t<string>org.openh2c.mail.{vlan_short}.{member_id}</string>\n\
         \t\t\t<key>PayloadUUID</key>\n\
         \t\t\t<string>55555555-6666-4000-8000-{vlan_short}</string>\n\
         \t\t\t<key>EmailAccountDescription</key>\n\
         \t\t\t<string>Home Mail Vault ({member_id}@mail.home.arpa)</string>\n\
         \t\t\t<key>EmailAccountType</key>\n\
         \t\t\t<string>EmailTypeIMAP</string>\n\
         \t\t\t<key>EmailAddress</key>\n\
         \t\t\t<string>{member_id}@mail.home.arpa</string>\n\
         \t\t\t<key>IncomingMailServerHostName</key>\n\
         \t\t\t<string>mail.home.arpa</string>\n\
         \t\t\t<key>IncomingMailServerPortNumber</key>\n\
         \t\t\t<integer>{imap_port}</integer>\n\
         \t\t\t<key>IncomingMailServerUsername</key>\n\
         \t\t\t<string>{member_id}</string>\n\
         \t\t\t<key>IncomingPassword</key>\n\
         \t\t\t<string>{}</string>\n\
         \t\t\t<key>IncomingMailServerUseSSL</key>\n\
         \t\t\t<false/>\n\
         \t\t</dict>\n\
         \t</array>\n\
         </dict>\n\
         </plist>\n",
        params.home_domain, member.display_name, params.home_domain, member.app_password
    )
}

/// Generate a 1-tap Android / Desktop JSON onboarding bundle for `member`.
#[must_use]
pub fn generate_cross_platform_bundle(
    params: &DeviceProvisioningParams,
    member: &EnrolledFamilyMember,
) -> CrossPlatformOnboardingBundle {
    let endpoints = HomeArpaEndpoints::for_vlan_id(&params.vlan_id);
    let tls_port = params.ports.object_storage_tls_port;

    CrossPlatformOnboardingBundle {
        member_id: member.member_id.clone(),
        display_name: member.display_name.clone(),
        home_domain: params.home_domain.to_string(),
        vpn_ikev2_server: params.vpn_server_host.clone(),
        home_dns_server: params.home_dns_server_ip.to_string(),
        s3_object_storage: S3ClientConfigBlock {
            https_local_endpoint: format!("https://{}:{tls_port}", endpoints.s3_local),
            https_global_ca_endpoint: format!("https://{}:{tls_port}", endpoints.s3_global_ca),
            h2cs_native_endpoint: format!("h2cs://{}:{tls_port}/s3", params.home_domain),
            region: "home-1".to_string(),
            access_key_id: member.s3_access_key.clone(),
            secret_access_key: member.s3_secret_key.clone(),
            private_buckets: vec![
                "documents".to_string(),
                "downloads".to_string(),
                "photos".to_string(),
                "backups".to_string(),
            ],
            shared_family_buckets: vec![
                "family-documents".to_string(),
                "family-downloads".to_string(),
                "family-photos".to_string(),
                "family-backups".to_string(),
            ],
        },
        webdav_file_browser_url: format!("https://{}:{tls_port}/webdav/", endpoints.files_local),
        plain_ip_nfs_mount_cmd: format!(
            "sudo mount -t nfs -o vers=3,tcp,port={},mountport={} {}:/ /mnt/my-home",
            params.ports.nfs_tcp_port, params.ports.nfs_tcp_port, endpoints.nfs_local
        ),
        imap_mail: ImapClientConfigBlock {
            imap_host: endpoints.mail_local.clone(),
            imap_port: params.ports.mail_imap_port,
            email_address: format!("{}@mail.home.arpa", member.member_id),
            username: member.member_id.clone(),
            password: member.app_password.clone(),
            encryption: "VPN-Cloud-VLAN-IP (zero double-TLS overhead)".to_string(),
        },
        endpoints,
        home_local_ca_pem: params.home_local_ca_pem.clone(),
        openh2c_root_ca_pem: params.openh2c_root_ca_pem.clone(),
    }
}
