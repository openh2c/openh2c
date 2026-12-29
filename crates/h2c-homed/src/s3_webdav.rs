//! S3-Compatible Object Storage REST API (`s3.home.arpa`) & RFC 4918 WebDAV File Browser
//! (`files.home.arpa` / `photos.home.arpa`), backed by `UnifiedHomeStorage` (primary + USB drives)
//! and guarded by default-deny [`ObjectStorageOptInGrant`] firewall checks!
//!
//! ## Bucket-to-Namespace Mapping
//! - **`family-documents`, `family-downloads`, `family-photos`, `family-mail`, `family-backups`**
//!   -> Shared global `family` namespace (`StorageNamespace::FamilyGlobal`).
//! - **`documents`, `downloads`, `photos`, `mail`, `backups`**
//!   -> Authenticated family member's private namespace (`StorageNamespace::MemberPrivate(caller_id)`).
//! - **`user-<member_id>-<collection>`**
//!   -> Explicit private member bucket (enforces `403 Forbidden` if a different family member attempts access!).

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{Path, OriginalUri, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use h2c_advd::unix_now;
use h2c_core::{ShareCapabilityGrant, StorageNamespace};

use crate::{
    error::{HomeError, Result},
    firewall::StorageProtocolKind,
    server::HomeServerNode,
};

/// Header or query param carrying an account-free cross-ecosystem [`ShareCapabilityGrant`].
pub const SHARE_GRANT_HEADER: &str = "x-h2c-share-grant";

/// Handle S3 bucket listing / ListObjectsV2 (`GET /s3/{bucket}`).
pub async fn handle_s3_list_bucket(
    State(node): State<Arc<HomeServerNode>>,
    OriginalUri(uri): OriginalUri,
    Path(bucket): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let raw_query = uri.query().unwrap_or("");
    let prefix = extract_query_param(raw_query, "prefix").unwrap_or_default();

    // Check if accessed via an account-free cross-ecosystem ShareCapabilityGrant!
    if let Some(grant) = resolve_request_share_grant(&node, &headers, raw_query).await? {
        let (ns, col) = resolve_s3_bucket_with_default_owner(&bucket, None)?;
        node.firewall
            .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::S3)
            .await?;
        grant
            .verify_access(
                node.home_root.public_key(),
                1,
                unix_now(),
                &bucket,
                &prefix,
                false,
            )
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;

        let objs = node
        .storage
        .list_objects_unchecked(&ns, &col, &prefix)
        .await?;
        return Ok(render_s3_list_xml(&bucket, &prefix, &objs));
    }

    // Commercial opaque API key (`Bearer h2c_ak_...` / `X-H2C-Api-Key`) or paired SigV4 (`AKIAH2C...`)
    if let Some(comm) = resolve_commercial_caller(&node, "GET", uri.path(), raw_query, &headers, &[]).await? {
        comm.enforce_storage(&bucket, &prefix, false)?;
        let (ns, col) = resolve_s3_bucket_with_default_owner(&bucket, Some(&comm.owner_member_id))?;
        node.firewall
            .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::S3)
            .await?;
        let objs = node.storage.list_objects_unchecked(&ns, &col, &prefix).await?;
        return Ok(render_s3_list_xml(&bucket, &prefix, &objs));
    }

    let caller = node
        .accounts
        .authenticate_http_headers("GET", uri.path(), raw_query, &headers, &[])
        .await?;
    let (ns, col) = resolve_s3_bucket_with_default_owner(&bucket, Some(&caller.member_id))?;
    node.firewall
        .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::S3)
        .await?;

    let objs = node
        .storage
        .list_objects(&caller.member_id, caller.role, &ns, &col, &prefix)
        .await?;
    Ok(render_s3_list_xml(&bucket, &prefix, &objs))
}

/// Handle S3 object `GET`, `HEAD`, `PUT`, and `DELETE` (`/s3/{bucket}/{*key}`).
pub async fn handle_s3_object(
    State(node): State<Arc<HomeServerNode>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let raw_query = uri.query().unwrap_or("");
    let is_write = matches!(method, Method::PUT | Method::DELETE);

    // 1. Account-free cross-ecosystem ShareCapabilityGrant path
    if let Some(grant) = resolve_request_share_grant(&node, &headers, raw_query).await? {
        let (ns, col) = resolve_s3_bucket_with_default_owner(&bucket, None)?;
        node.firewall
            .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::S3)
            .await?;
        grant
            .verify_access(
                node.home_root.public_key(),
                1,
                unix_now(),
                &bucket,
                &key,
                is_write,
            )
            .map_err(|e| HomeError::Forbidden(e.to_string()))?;

        return match method {
            Method::GET | Method::HEAD => {
                let (meta, bytes) = node.storage.get_object_unchecked(&ns, &col, &key).await?;
                let out_body = if method == Method::HEAD { Vec::new() } else { bytes };
                Ok((
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, meta.content_type),
                        (header::ETAG, format!("\"{}\"", meta.blake3_hex)),
                    ],
                    out_body,
                )
                    .into_response())
            }
            Method::PUT => {
                let ct = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok());
                let meta = node
                    .storage
                    .put_object_unchecked(ns, &col, &key, &body, ct)
                    .await?;
                Ok((
                    StatusCode::OK,
                    [(header::ETAG, format!("\"{}\"", meta.blake3_hex))],
                    Vec::<u8>::new(),
                )
                    .into_response())
            }
            _ => Err(HomeError::Forbidden(
                "DELETE not permitted via ShareCapabilityGrant".to_string(),
            )),
        };
    }

    // 2. Commercial opaque API key (`Bearer h2c_ak_...` / `X-H2C-Api-Key`) or paired SigV4 (`AKIAH2C...`)
    if let Some(comm) =
        resolve_commercial_caller(&node, method.as_str(), uri.path(), raw_query, &headers, &body)
            .await?
    {
        comm.enforce_storage(&bucket, &key, is_write)?;
        let (ns, col) = resolve_s3_bucket_with_default_owner(&bucket, Some(&comm.owner_member_id))?;
        node.firewall
            .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::S3)
            .await?;
        return match method {
            Method::GET | Method::HEAD => {
                let (meta, bytes) = node.storage.get_object_unchecked(&ns, &col, &key).await?;
                let out_body = if method == Method::HEAD { Vec::new() } else { bytes };
                Ok((
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, meta.content_type),
                        (header::ETAG, format!("\"{}\"", meta.blake3_hex)),
                    ],
                    out_body,
                )
                    .into_response())
            }
            Method::PUT => {
                let ct = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok());
                let meta = node
                    .storage
                    .put_object_unchecked(ns, &col, &key, &body, ct)
                    .await?;
                Ok((
                    StatusCode::OK,
                    [(header::ETAG, format!("\"{}\"", meta.blake3_hex))],
                    Vec::<u8>::new(),
                )
                    .into_response())
            }
            Method::DELETE => {
                node.storage
                    .delete_object(
                        &comm.owner_member_id,
                        h2c_core::FamilyRole::ParentAdmin,
                        &ns,
                        &col,
                        &key,
                    )
                    .await?;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            _ => Err(HomeError::BadRequest(format!(
                "unsupported S3 HTTP method {method}"
            ))),
        };
    }

    // 3. Authenticated Family Member (`AWS4-HMAC-SHA256` SigV4, Basic, or Bearer)
    let caller = node
        .accounts
        .authenticate_http_headers(method.as_str(), uri.path(), raw_query, &headers, &body)
        .await?;
    let (ns, col) = resolve_s3_bucket_with_default_owner(&bucket, Some(&caller.member_id))?;
    node.firewall
        .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::S3)
        .await?;

    match method {
        Method::PUT => {
            let ct = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            let meta = node
                .storage
                .put_object(
                    &caller.member_id,
                    caller.role,
                    ns,
                    &col,
                    &key,
                    &body,
                    ct,
                )
                .await?;
            Ok((
                StatusCode::OK,
                [(header::ETAG, format!("\"{}\"", meta.blake3_hex))],
                Vec::<u8>::new(),
            )
                .into_response())
        }
        Method::GET | Method::HEAD => {
            let (meta, bytes) = node
                .storage
                .get_object(&caller.member_id, caller.role, &ns, &col, &key)
                .await?;
            let out_body = if method == Method::HEAD { Vec::new() } else { bytes };
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, meta.content_type),
                    (header::ETAG, format!("\"{}\"", meta.blake3_hex)),
                ],
                out_body,
            )
                .into_response())
        }
        Method::DELETE => {
            node.storage
                .delete_object(&caller.member_id, caller.role, &ns, &col, &key)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(HomeError::BadRequest(format!(
            "unsupported S3 HTTP method {method}"
        ))),
    }
}

/// Handle RFC 4918 WebDAV requests (`/webdav` and `/webdav/{*dav_path}`) for iOS `Files.app`,
/// macOS `Finder`, Windows Explorer, and Android file managers (`documents`, `downloads`, `photos`).
pub async fn handle_webdav(
    State(node): State<Arc<HomeServerNode>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    if method == Method::OPTIONS {
        return Ok((
            StatusCode::OK,
            [
                ("DAV", "1, 2"),
                ("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL"),
            ],
            Vec::<u8>::new(),
        )
            .into_response());
    }

    let raw_query = uri.query().unwrap_or("");
    let caller = node
        .accounts
        .authenticate_http_headers(method.as_str(), uri.path(), raw_query, &headers, &body)
        .await?;

    let rel_dav = uri
        .path()
        .strip_prefix("/webdav")
        .unwrap_or("")
        .trim_matches('/');

    // `PROPFIND` directory listing (`207 Multi-Status` XML)
    if method.as_str() == "PROPFIND" {
        if rel_dav.is_empty() {
            let xml = render_webdav_multistatus(&[
                ("/webdav/my/", true, 0),
                ("/webdav/family/", true, 0),
            ]);
            return Ok((
                StatusCode::MULTI_STATUS,
                [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
                xml,
            )
                .into_response());
        }

        let (ns, col, prefix) = parse_webdav_target(rel_dav, &caller.member_id)?;
        node.firewall
            .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::WebDav)
            .await?;
        let objs = node
            .storage
            .list_objects(&caller.member_id, caller.role, &ns, &col, &prefix)
            .await?;
        let base_href = format!("/webdav/{rel_dav}");
        let mut items = vec![(base_href.clone(), true, 0u64)];
        for obj in objs {
            let root_scope = match &ns {
                StorageNamespace::FamilyGlobal => "family".to_string(),
                StorageNamespace::MemberPrivate(m) if m == &caller.member_id => "my".to_string(),
                StorageNamespace::MemberPrivate(m) => format!("users/{m}"),
            };
            items.push((
                format!("/webdav/{root_scope}/{}/{}", obj.collection, obj.key),
                false,
                obj.size_bytes,
            ));
        }
        let ref_items: Vec<(&str, bool, u64)> = items
            .iter()
            .map(|(h, d, s)| (h.as_str(), *d, *s))
            .collect();
        return Ok((
            StatusCode::MULTI_STATUS,
            [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
            render_webdav_multistatus(&ref_items),
        )
            .into_response());
    }

    if method.as_str() == "MKCOL" {
        return Ok(StatusCode::CREATED.into_response());
    }

    let (ns, col, key) = parse_webdav_target(rel_dav, &caller.member_id)?;
    node.firewall
        .enforce_object_storage_opt_in(&ns, &col, StorageProtocolKind::WebDav)
        .await?;

    match method {
        Method::GET | Method::HEAD => {
            let (meta, bytes) = node
                .storage
                .get_object(&caller.member_id, caller.role, &ns, &col, &key)
                .await?;
            let out = if method == Method::HEAD { Vec::new() } else { bytes };
            Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, meta.content_type)],
                out,
            )
                .into_response())
        }
        Method::PUT => {
            let ct = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            node.storage
                .put_object(
                    &caller.member_id,
                    caller.role,
                    ns,
                    &col,
                    &key,
                    &body,
                    ct,
                )
                .await?;
            Ok(StatusCode::CREATED.into_response())
        }
        Method::DELETE => {
            node.storage
                .delete_object(&caller.member_id, caller.role, &ns, &col, &key)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(HomeError::BadRequest(format!(
            "unsupported WebDAV method {method}"
        ))),
    }
}

fn resolve_s3_bucket_with_default_owner(
    bucket: &str,
    default_member_id: Option<&str>,
) -> Result<(StorageNamespace, String)> {
    let lower = bucket.trim().to_ascii_lowercase();
    if let Some(col) = lower.strip_prefix("family-") {
        return Ok((StorageNamespace::FamilyGlobal, col.to_string()));
    }
    if let Some(rest) = lower.strip_prefix("user-")
        && let Some((member_id, col)) = rest.rsplit_once('-')
    {
        return Ok((
            StorageNamespace::MemberPrivate(member_id.to_string()),
            col.to_string(),
        ));
    }
    if let Some(member_id) = default_member_id {
        return Ok((
            StorageNamespace::MemberPrivate(member_id.to_string()),
            lower,
        ));
    }
    Err(HomeError::BadRequest(format!(
        "ambiguous S3 bucket `{bucket}` for anonymous share grant (use `family-<col>` or `user-<member>-<col>`)"
    )))
}

fn parse_webdav_target(
    rel_dav: &str,
    caller_member_id: &str,
) -> Result<(StorageNamespace, String, String)> {
    if let Some(rest) = rel_dav.strip_prefix("family/") {
        let (col, key) = rest.split_once('/').unwrap_or((rest, ""));
        return Ok((
            StorageNamespace::FamilyGlobal,
            col.to_string(),
            key.to_string(),
        ));
    }
    if let Some(rest) = rel_dav.strip_prefix("my/") {
        let (col, key) = rest.split_once('/').unwrap_or((rest, ""));
        return Ok((
            StorageNamespace::MemberPrivate(caller_member_id.to_string()),
            col.to_string(),
            key.to_string(),
        ));
    }
    if let Some(rest) = rel_dav.strip_prefix("users/") {
        let (target_member, after) = rest.split_once('/').ok_or_else(|| {
            HomeError::BadRequest("expected `/webdav/users/<member>/<collection>/...`".to_string())
        })?;
        let (col, key) = after.split_once('/').unwrap_or((after, ""));
        return Ok((
            StorageNamespace::MemberPrivate(target_member.to_string()),
            col.to_string(),
            key.to_string(),
        ));
    }
    Err(HomeError::BadRequest(format!(
        "unknown WebDAV path `/webdav/{rel_dav}` (use `/webdav/my/...` or `/webdav/family/...`)"
    )))
}

async fn resolve_request_share_grant(
    node: &HomeServerNode,
    headers: &HeaderMap,
    raw_query: &str,
) -> Result<Option<ShareCapabilityGrant>> {
    if let Some(share_id) = extract_query_param(raw_query, "share") {
        let g = node
            .lookup_share_grant(share_id.trim())
            .await
            .ok_or_else(|| HomeError::Forbidden("unknown or expired share link ID".to_string()))?;
        return Ok(Some(g));
    }
    if let Some(h) = headers.get(SHARE_GRANT_HEADER).and_then(|v| v.to_str().ok()) {
        return Ok(Some(ShareCapabilityGrant::from_token_string(h.trim())?));
    }
    if let Some(inline) = extract_query_param(raw_query, "grant") {
        return Ok(Some(ShareCapabilityGrant::from_token_string(&inline)?));
    }
    Ok(None)
}

fn extract_query_param(raw_query: &str, key: &str) -> Option<String> {
    for kv in raw_query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

fn render_s3_list_xml(
    bucket: &str,
    prefix: &str,
    objs: &[crate::storage::StoredObjectMeta],
) -> Response {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>{bucket}</Name><Prefix>{prefix}</Prefix><KeyCount>{}</KeyCount>",
        objs.len()
    );
    for o in objs {
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"{}\"</ETag></Contents>",
            o.key, o.size_bytes, o.blake3_hex
        ));
    }
    xml.push_str("</ListBucketResult>");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml")],
        xml,
    )
        .into_response()
}

fn render_webdav_multistatus(entries: &[(&str, bool, u64)]) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
    );
    for (href, is_dir, size) in entries {
        let rtype = if *is_dir { "<D:collection/>" } else { "" };
        xml.push_str(&format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop>\
             <D:resourcetype>{rtype}</D:resourcetype>\
             <D:getcontentlength>{size}</D:getcontentlength>\
             </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        ));
    }
    xml.push_str("</D:multistatus>");
    xml
}

async fn resolve_commercial_caller(
    node: &HomeServerNode,
    method: &str,
    uri_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    payload: &[u8],
) -> Result<Option<crate::commercial::CommercialCaller>> {
    if let Some(c) = node
        .commercial
        .try_authenticate_bearer_or_header(headers)
        .await?
    {
        return Ok(Some(c));
    }
    node.commercial
        .try_authenticate_sigv4(method, uri_path, raw_query, headers, payload)
        .await
}
