use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroU32;
use std::time::Duration;

use myctx_net_guard::{ConnectError, Host, http_client_builder};
use myctx_plugin_api::{Failure, PluginError, Reason};
use myctx_types::{BoxFuture, PaperlessDocId, PaperlessLogin, PaperlessSettings};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_DISPOSITION, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use url::Url;

use crate::address::validate_and_normalize_base_url;
use crate::documents::{
    PaperlessDocumentDetail, PaperlessDocumentSummary, PaperlessPage, RawNamedObject,
    RawPaperlessDoc, clean_opt_string, map_raw_detail, map_raw_summary,
};
use crate::draft::sanitize_pdf_filename;
use crate::login::validate;

const PAPERLESS_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap on Paperless JSON API responses (`4 MiB`).
pub const MAX_PAPERLESS_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on downloaded Paperless PDF bytes (`25 MiB`).
pub const MAX_PAPERLESS_PDF_BYTES: usize = 25 * 1024 * 1024;
const MAX_PAPERLESS_LIST_LIMIT: usize = 50;

/// Result of `PaperlessTransport::test_connection`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessTestResult {
    pub document_count: u64,
    pub tags: Vec<String>,
}

/// Paginated list result returned by `PaperlessTransport::list_documents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessListResult {
    pub has_more: bool,
    pub documents: Vec<PaperlessDocumentSummary>,
}

/// Which part of a list to get. The size stays the same for all pages of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessPlace {
    pub page: NonZeroU32,
    pub size: usize,
}

/// Verified PDF binary downloaded from Paperless-ngx `/api/documents/{id}/download/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperlessDownloadedPdf {
    pub filename: String,
    pub bytes: Vec<u8>,
}

/// Abstraction over Paperless-ngx REST API operations for deterministic offline tests.
pub trait PaperlessTransport: Send + Sync {
    fn test_connection<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessTestResult, PluginError>>;

    fn list_documents<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        query: Option<&'a str>,
        place: PaperlessPlace,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessListResult, PluginError>>;

    fn get_document<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        doc_id: PaperlessDocId,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessDocumentDetail, PluginError>>;

    fn download_document_pdf<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        doc_id: PaperlessDocId,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessDownloadedPdf, PluginError>>;
}

/// Production Paperless-ngx HTTP/REST client with SSRF IP pinning, no redirects, and strict caps.
#[derive(Debug, Default)]
pub struct LivePaperlessTransport;

async fn build_paperless_session(
    cfg: &PaperlessSettings,
    creds: &PaperlessLogin,
    allowed_private_hosts: &[Host],
) -> Result<(String, reqwest::Client, HeaderValue), PluginError> {
    let base = validate_and_normalize_base_url(&cfg.base_url)?;
    let client = client_for(&base, allowed_private_hosts).await?;
    let auth = build_auth_header(creds)?;
    Ok((base, client, auth))
}

impl PaperlessTransport for LivePaperlessTransport {
    fn test_connection<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessTestResult, PluginError>> {
        Box::pin(async move {
            let (base, client, auth) =
                build_paperless_session(cfg, creds, allowed_private_hosts).await?;

            let docs_url = format!("{base}/api/documents/?page_size=1");
            let docs_bytes = fetch_json_bytes(&client, &docs_url, &auth).await?;
            let docs_page: PaperlessPage<RawPaperlessDoc> = serde_json::from_slice(&docs_bytes)
                .map_err(|_may_contain_content| {
                    PluginError::unavailable(
                        Reason::Other,
                        "Paperless-ngx returned an unexpected documents response.",
                    )
                })?;

            let tags_map = fetch_tags(&client, &base, &auth, None).await?;
            let mut tags: Vec<String> = tags_map.into_values().collect();
            tags.sort();
            tags.dedup();

            Ok(PaperlessTestResult {
                document_count: docs_page.count,
                tags,
            })
        })
    }

    fn list_documents<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        query: Option<&'a str>,
        place: PaperlessPlace,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessListResult, PluginError>> {
        Box::pin(async move {
            let (base, client, auth) =
                build_paperless_session(cfg, creds, allowed_private_hosts).await?;
            let size = place.size.clamp(1, MAX_PAPERLESS_LIST_LIMIT);

            let wanted_tags: BTreeSet<String> = cfg
                .include_tags
                .iter()
                .map(|t| t.trim().to_lowercase())
                .filter(|t| !t.is_empty())
                .collect();

            // Only a configured tag filter needs the catalog before the document query.
            let catalog = if wanted_tags.is_empty() {
                None
            } else {
                Some(fetch_tags(&client, &base, &auth, None).await?)
            };
            let mut url = Url::parse(&format!("{base}/api/documents/")).map_err(|_not_a_url| {
                PluginError::Invalid("Invalid Paperless-ngx server URL.".to_string())
            })?;
            {
                let mut pairs = url.query_pairs_mut();
                // Many documents have the same day, and pages need one order.
                pairs.append_pair("ordering", "-created,-id");
                pairs.append_pair("page_size", &size.to_string());
                pairs.append_pair("page", &place.page.to_string());
                if let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) {
                    pairs.append_pair("query", q);
                }
                if let Some(tags_map) = &catalog {
                    let mut matching_ids: Vec<u64> = tags_map
                        .iter()
                        .filter(|(_, name)| wanted_tags.contains(&name.trim().to_lowercase()))
                        .map(|(&id, _)| id)
                        .collect();
                    matching_ids.sort_unstable();
                    if matching_ids.is_empty() {
                        return Ok(PaperlessListResult {
                            has_more: false,
                            documents: Vec::new(),
                        });
                    }
                    let ids_param = matching_ids
                        .iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    pairs.append_pair("tags__id__in", &ids_param);
                }
            }

            let (raw_bytes, corr_res, types_res) = tokio::join!(
                fetch_json_bytes(&client, url.as_str(), &auth),
                fetch_named_map(&client, &base, "correspondents", &auth),
                fetch_named_map(&client, &base, "document_types", &auth),
            );
            let raw_bytes = match raw_bytes {
                // Documents were deleted since the page before.
                Err(PluginError::NotFound) if place.page > NonZeroU32::MIN => {
                    return Ok(PaperlessListResult {
                        has_more: false,
                        documents: Vec::new(),
                    });
                }
                raw_bytes => raw_bytes?,
            };
            let corr_map = names_or_empty("correspondents", corr_res);
            let types_map = names_or_empty("document_types", types_res);
            let page: PaperlessPage<RawPaperlessDoc> =
                serde_json::from_slice(&raw_bytes).map_err(|_may_contain_content| {
                    PluginError::unavailable(
                        Reason::Other,
                        "Paperless-ngx returned an unexpected documents list response.",
                    )
                })?;

            let tags_map = match catalog {
                Some(tags) => tags,
                None => {
                    let ids: BTreeSet<_> = page
                        .results
                        .iter()
                        .flat_map(|doc| doc.tags.iter().copied())
                        .collect();
                    fetch_tags(&client, &base, &auth, Some(ids)).await?
                }
            };
            let mut documents = Vec::with_capacity(page.results.len());
            page.results
                .into_iter()
                .try_for_each(|raw| -> Result<(), PluginError> {
                    let summary = map_raw_summary(raw, &corr_map, &types_map, &tags_map)?;
                    if !wanted_tags.is_empty()
                        && !summary
                            .tags
                            .iter()
                            .any(|t| wanted_tags.contains(&t.trim().to_lowercase()))
                    {
                        return Ok(());
                    }
                    documents.push(summary);
                    Ok(())
                })?;

            Ok(PaperlessListResult {
                has_more: page.next.is_some(),
                documents,
            })
        })
    }

    fn get_document<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        doc_id: PaperlessDocId,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessDocumentDetail, PluginError>> {
        Box::pin(async move {
            let (base, client, auth) =
                build_paperless_session(cfg, creds, allowed_private_hosts).await?;

            let doc_url = format!("{base}/api/documents/{doc_id}/");
            let (doc_bytes_res, corr_res, types_res) = tokio::join!(
                fetch_json_bytes(&client, &doc_url, &auth),
                fetch_named_map(&client, &base, "correspondents", &auth),
                fetch_named_map(&client, &base, "document_types", &auth),
            );

            let doc_bytes = doc_bytes_res?;
            let raw: RawPaperlessDoc =
                serde_json::from_slice(&doc_bytes).map_err(|_may_contain_content| {
                    PluginError::unavailable(
                        Reason::Other,
                        "Paperless-ngx returned an unexpected document detail response.",
                    )
                })?;

            let ids = raw.tags.iter().copied().collect();
            let tags_map = fetch_tags(&client, &base, &auth, Some(ids)).await?;
            let corr_map = names_or_empty("correspondents", corr_res);
            let types_map = names_or_empty("document_types", types_res);

            map_raw_detail(raw, &corr_map, &types_map, &tags_map)
        })
    }

    fn download_document_pdf<'a>(
        &'a self,
        cfg: &'a PaperlessSettings,
        creds: &'a PaperlessLogin,
        doc_id: PaperlessDocId,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<PaperlessDownloadedPdf, PluginError>> {
        Box::pin(async move {
            let (base, client, auth) =
                build_paperless_session(cfg, creds, allowed_private_hosts).await?;

            let url = format!("{base}/api/documents/{doc_id}/download/");
            let resp = client
                .get(&url)
                .header(AUTHORIZATION, auth)
                .header(ACCEPT, HeaderValue::from_static("application/pdf, */*"))
                .send()
                .await
                .map_err(map_reqwest_error)?;

            check_response_status(resp.status())?;

            let header_filename = resp
                .headers()
                .get(CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok())
                .and_then(extract_content_disposition_filename);

            let bytes =
                read_bounded_body(resp, MAX_PAPERLESS_PDF_BYTES, "Paperless PDF download").await?;

            if !bytes.starts_with(b"%PDF-") {
                return Err(PluginError::WrongFile(
                    "Downloaded Paperless file is not a valid PDF document (missing %PDF- header)."
                        .to_string(),
                ));
            }

            let filename = sanitize_pdf_filename(header_filename.as_deref(), doc_id);
            Ok(PaperlessDownloadedPdf { filename, bytes })
        })
    }
}

async fn client_for(
    base_url: &str,
    allowed_private_hosts: &[Host],
) -> Result<reqwest::Client, PluginError> {
    let url = Url::parse(base_url).map_err(|_not_a_url| {
        PluginError::Invalid("Paperless server URL must be a valid URL.".to_string())
    })?;
    http_client_builder(&url, allowed_private_hosts)
        .await
        .map_err(|error| {
            let reason = match error {
                ConnectError::InvalidUrl => {
                    return PluginError::Invalid(
                        "Paperless server URL has no valid host and port.".into(),
                    );
                }
                ConnectError::TimedOut(_) => Reason::TimedOut,
                _ => Reason::Other,
            };
            let text = format!("Paperless connection failed: {error}.");
            PluginError::Unavailable(Failure {
                reason,
                error: anyhow::Error::new(error).context(text),
            })
        })?
        .timeout(PAPERLESS_TOTAL_TIMEOUT)
        .build()
        .map_err(|error| {
            tracing::error!(%error, "failed constructing Paperless HTTP client");
            PluginError::Other(anyhow::anyhow!(
                "Failed initializing Paperless HTTP client."
            ))
        })
}

/// Names only decorate a document, so a failed lookup must not fail the request.
fn names_or_empty(
    resource: &str,
    names: Result<HashMap<u64, String>, PluginError>,
) -> HashMap<u64, String> {
    names.unwrap_or_else(|error| {
        tracing::warn!(resource, %error, "Paperless names unavailable; continuing without them");
        HashMap::new()
    })
}

fn build_auth_header(creds: &PaperlessLogin) -> Result<HeaderValue, PluginError> {
    validate(creds)?;
    let mut val = HeaderValue::from_str(&format!("Token {}", creds.api_token.as_ref().expose()))
        .map_err(|_invalid| {
            PluginError::Invalid("Paperless API token contains invalid HTTP header bytes.".into())
        })?;
    val.set_sensitive(true);
    Ok(val)
}

fn map_reqwest_error(err: reqwest::Error) -> PluginError {
    if err.is_timeout() {
        PluginError::unavailable(Reason::TimedOut, "Paperless-ngx request timed out.")
    } else if err.is_connect() {
        PluginError::unavailable(Reason::Other, "Paperless-ngx connection failed.")
    } else {
        PluginError::unavailable(Reason::Other, "Paperless-ngx HTTP request failed.")
    }
}

fn check_response_status(status: reqwest::StatusCode) -> Result<(), PluginError> {
    if status.is_success() {
        return Ok(());
    }
    if status.is_redirection() {
        return Err(PluginError::unavailable(
            Reason::Redirected,
            "Paperless-ngx server returned an HTTP redirect; configure the final canonical server URL directly.",
        ));
    }
    if matches!(
        status,
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
    ) {
        return Err(PluginError::unavailable(
            Reason::LoginRefused,
            format!(
                "Paperless-ngx rejected the API token (HTTP {}).",
                status.as_u16()
            ),
        ));
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(PluginError::NotFound);
    }
    Err(PluginError::unavailable(
        Reason::Other,
        format!("Paperless-ngx request failed (HTTP {}).", status.as_u16()),
    ))
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, PluginError> {
    if let Some(declared) = resp.content_length()
        && declared > max_bytes as u64
    {
        return Err(PluginError::TooLarge(format!(
            "{label} ({declared} bytes) exceeds maximum allowed size ({max_bytes} bytes)."
        )));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes).min(1024 * 1024));
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_error)? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(PluginError::TooLarge(format!(
                "{label} exceeds maximum allowed size ({max_bytes} bytes)."
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn fetch_json_bytes(
    client: &reqwest::Client,
    url: &str,
    auth: &HeaderValue,
) -> Result<Vec<u8>, PluginError> {
    let resp = client
        .get(url)
        .header(AUTHORIZATION, auth.clone())
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .send()
        .await
        .map_err(map_reqwest_error)?;

    check_response_status(resp.status())?;
    read_bounded_body(resp, MAX_PAPERLESS_JSON_BYTES, "Paperless JSON response").await
}

async fn fetch_named_map(
    client: &reqwest::Client,
    base_url: &str,
    resource: &str,
    auth: &HeaderValue,
) -> Result<HashMap<u64, String>, PluginError> {
    let (page, _) = fetch_named_page(client, base_url, resource, auth, 1).await?;
    Ok(page.names().collect())
}

async fn fetch_named_page(
    client: &reqwest::Client,
    base_url: &str,
    resource: &str,
    auth: &HeaderValue,
    page: usize,
) -> Result<(PaperlessPage<RawNamedObject>, usize), PluginError> {
    let url = format!("{base_url}/api/{resource}/?page_size=100&page={page}");
    let bytes = fetch_json_bytes(client, &url, auth).await?;
    let page = serde_json::from_slice(&bytes).map_err(|_may_contain_content| {
        PluginError::unavailable(
            Reason::Other,
            format!("Paperless-ngx returned an unexpected {resource} response."),
        )
    })?;
    Ok((page, bytes.len()))
}

impl PaperlessPage<RawNamedObject> {
    fn names(self) -> impl Iterator<Item = (u64, String)> {
        self.results
            .into_iter()
            .filter_map(|obj| clean_opt_string(Some(obj.name)).map(|name| (obj.id, name)))
    }
}

/// Filters and connection checks need the full catalog. Otherwise stop as soon as
/// the names for the requested documents are known.
async fn fetch_tags(
    client: &reqwest::Client,
    base: &str,
    auth: &HeaderValue,
    mut missing: Option<BTreeSet<u64>>,
) -> Result<HashMap<u64, String>, PluginError> {
    if missing.as_ref().is_some_and(BTreeSet::is_empty) {
        return Ok(HashMap::new());
    }
    timeout(PAPERLESS_TOTAL_TIMEOUT, async {
        let mut names = HashMap::new();
        let mut page_number = 1;
        let mut seen = 0;
        let mut remaining = MAX_PAPERLESS_JSON_BYTES;
        loop {
            // Never follow the upstream next URL to another server.
            let (page, size) = fetch_named_page(client, base, "tags", auth, page_number).await?;
            remaining = remaining.checked_sub(size).ok_or_else(|| {
                PluginError::TooLarge(
                    "Paperless-ngx tag lookup exceeded the JSON size limit.".into(),
                )
            })?;
            seen += page.results.len() as u64;
            let has_more = page.next.is_some();
            let count = page.count;
            let empty = page.results.is_empty();
            page.names().for_each(|(id, name)| {
                if missing.as_mut().is_none_or(|wanted| wanted.remove(&id)) {
                    names.insert(id, name);
                }
            });
            if missing.as_ref().is_some_and(BTreeSet::is_empty) {
                return Ok(names);
            }
            // A full catalog must contain a distinct, non-blank name entry per tag ID.
            if missing.is_none() && names.len() as u64 != seen {
                return Err(PluginError::unavailable(
                    Reason::Other,
                    "Paperless-ngx returned duplicate tag IDs or missing tag names.",
                ));
            }
            if !has_more && missing.is_none() && (count == 0 || seen == count) {
                return Ok(names);
            }
            if !has_more || empty || (count != 0 && seen >= count) {
                return Err(PluginError::unavailable(
                    Reason::Other,
                    "Paperless-ngx returned an incomplete tag list.",
                ));
            }
            page_number += 1;
        }
    })
    .await
    .map_err(|_elapsed| {
        PluginError::unavailable(Reason::TimedOut, "Paperless-ngx tag lookup timed out.")
    })?
}

fn extract_content_disposition_filename(header_val: &str) -> Option<String> {
    header_val.split(';').find_map(|part| {
        let trimmed = part.trim();
        let rest = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))?;
        let unquoted = rest.trim().trim_matches('"').trim_matches('\'');
        (!unquoted.is_empty()).then(|| unquoted.to_string())
    })
}

#[cfg(test)]
mod tests {
    use myctx_types::{DocumentTitle, PaperlessToken, PluginUuid, SyncMode};

    use super::*;
    use crate::draft::prepare_paperless_document_for_import;
    use crate::fake_server::spawn_mock_paperless_server;

    #[tokio::test]
    async fn connect_refuses_private_hosts() -> anyhow::Result<()> {
        let Err(err) = client_for("http://localhost:8000", &[]).await else {
            anyhow::bail!("localhost must be refused when not allowlisted");
        };
        assert!(
            err.to_string().contains("private/reserved address"),
            "{err}"
        );
        client_for("http://[::1]:8000", &["[::1]".parse()?]).await?;
        Ok(())
    }

    const FIRST: PaperlessPlace = PaperlessPlace {
        page: NonZeroU32::MIN,
        size: 10,
    };

    #[tokio::test]
    async fn a_list_goes_on_after_a_page() -> anyhow::Result<()> {
        let base_url = spawn_mock_paperless_server(|path, _| {
            if path.contains("page=3") {
                let body = br#"{"detail":"Invalid page."}"#.to_vec();
                return (404, "application/json", body);
            }
            let body = if !path.starts_with("/api/documents/") {
                r#"{"results":[]}"#
            } else if path.contains("ordering=-created%2C-id&page_size=10&page=2") {
                r#"{"count":11,"next":null,"results":[{"id":8,"tags":[]}]}"#
            } else {
                r#"{"count":11,"next":"page2","results":[{"id":7,"tags":[]}]}"#
            };
            (200, "application/json", body.as_bytes().to_vec())
        })
        .await?;
        let cfg: PaperlessSettings =
            serde_json::from_value(serde_json::json!({ "base_url": base_url }))?;
        let creds = PaperlessLogin {
            api_token: PaperlessToken::new("example-token".into()),
        };
        let allow = ["127.0.0.1".parse::<Host>()?];
        let second = PaperlessPlace {
            page: NonZeroU32::MIN.saturating_add(1),
            ..FIRST
        };
        for (place, doc_id, has_more) in [(FIRST, 7, true), (second, 8, false)] {
            let found = LivePaperlessTransport
                .list_documents(&cfg, &creds, None, place, &allow)
                .await?;
            assert_eq!(found.documents[0].doc_id.get(), doc_id);
            assert_eq!(found.has_more, has_more);
        }
        let after_the_end = PaperlessPlace {
            page: NonZeroU32::MIN.saturating_add(2),
            ..FIRST
        };
        let found = LivePaperlessTransport
            .list_documents(&cfg, &creds, None, after_the_end, &allow)
            .await?;
        assert!(found.documents.is_empty() && !found.has_more);
        Ok(())
    }

    #[tokio::test]
    async fn unfiltered_search_only_loads_tag_pages_referenced_by_results() -> anyhow::Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let base_url = spawn_mock_paperless_server(move |path, _| {
            let body = if path.starts_with("/api/tags/") {
                count.fetch_add(1, Ordering::Relaxed);
                if path.contains("page=2") {
                    return (503, "application/json", vec![]);
                }
                r#"{"count":2,"next":"page2","results":[{"id":1,"name":"Trip"}]}"#
            } else if path.starts_with("/api/documents/") && path.contains("query=untagged") {
                r#"{"count":1,"results":[{"id":7,"tags":[]}]}"#
            } else if path.starts_with("/api/documents/") {
                r#"{"count":1,"results":[{"id":8,"tags":[1]}]}"#
            } else {
                r#"{"results":[]}"#
            };
            (200, "application/json", body.as_bytes().to_vec())
        })
        .await?;
        let cfg: PaperlessSettings =
            serde_json::from_value(serde_json::json!({ "base_url": base_url }))?;
        let creds = PaperlessLogin {
            api_token: PaperlessToken::new("example-token".into()),
        };
        let allow = ["127.0.0.1".parse::<Host>()?];
        let transport = LivePaperlessTransport;
        let untagged = transport
            .list_documents(&cfg, &creds, Some("untagged"), FIRST, &allow)
            .await?;
        assert_eq!(untagged.documents[0].doc_id.get(), 7);
        assert_eq!(requests.load(Ordering::Relaxed), 0);
        let tagged = transport
            .list_documents(&cfg, &creds, None, FIRST, &allow)
            .await?;
        assert_eq!(tagged.documents[0].tags, ["Trip"]);
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn tag_filter_rejects_incomplete_catalogs() -> anyhow::Result<()> {
        for response in [
            r#"{"count":2,"results":[{"id":1,"name":"Travel"}]}"#,
            r#"{"count":1,"results":[{"id":1,"name":" "}]}"#,
            r#"{"results":[{"id":1,"name":"Trip"},{"id":1,"name":"Travel"}]}"#,
        ] {
            let base_url = spawn_mock_paperless_server(move |_, _| {
                (200, "application/json", response.as_bytes().to_vec())
            })
            .await?;
            let cfg: PaperlessSettings = serde_json::from_value(serde_json::json!({
                "base_url": base_url, "include_tags": ["missing"]
            }))?;
            let creds = PaperlessLogin {
                api_token: PaperlessToken::new("example-token".into()),
            };
            let allow = ["127.0.0.1".parse::<Host>()?];
            assert!(matches!(
                LivePaperlessTransport
                    .list_documents(&cfg, &creds, None, FIRST, &allow)
                    .await,
                Err(PluginError::Unavailable(_))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn tagged_document_requires_complete_tag_lookup() -> anyhow::Result<()> {
        let base_url = spawn_mock_paperless_server(|path, _| {
            let body = if path.starts_with("/api/documents/1/") {
                r#"{"id":1,"tags":[1,2]}"#
            } else if path.starts_with("/api/documents/2/") {
                r#"{"id":2,"tags":[3]}"#
            } else if path.starts_with("/api/documents/?") && path.contains("tags__id__in=2") {
                r#"{"count":1,"results":[{"id":4,"title":"Travel plans","tags":[2]}]}"#
            } else if path.starts_with("/api/documents/?") {
                r#"{"count":1,"results":[]}"#
            } else if path.starts_with("/api/tags/") && path.contains("page=2") {
                r#"{"count":2,"results":[{"id":2,"name":"Trip"}]}"#
            } else if path.starts_with("/api/tags/") {
                r#"{"count":2,"next":"https://example.com/ignored","results":[{"id":1,"name":"Travel"}]}"#
            } else {
                r#"{"results":[]}"#
            };
            (200, "application/json", body.as_bytes().to_vec())
        }).await?;
        let mut cfg: PaperlessSettings =
            serde_json::from_value(serde_json::json!({ "base_url": base_url }))?;
        let creds = PaperlessLogin {
            api_token: PaperlessToken::new("example-token".into()),
        };
        let allow = ["127.0.0.1".parse::<Host>()?];
        let transport = LivePaperlessTransport;
        let doc = transport
            .get_document(&cfg, &creds, PaperlessDocId::try_new(1)?, &allow)
            .await?;
        assert_eq!(doc.tags, ["Travel", "Trip"]);
        let info = transport.test_connection(&cfg, &creds, &allow).await?;
        assert_eq!(info.tags, ["Travel", "Trip"]);
        cfg.include_tags = vec!["trip".into()];
        let found = transport
            .list_documents(&cfg, &creds, None, FIRST, &allow)
            .await?;
        assert_eq!(found.documents.len(), 1);
        assert_eq!(found.documents[0].tags, ["Trip"]);
        assert_eq!(found.documents[0].doc_id.get(), 4);
        assert!(matches!(
            transport
                .get_document(&cfg, &creds, PaperlessDocId::try_new(2)?, &allow)
                .await,
            Err(PluginError::Unavailable(_))
        ));

        cfg.base_url = spawn_mock_paperless_server(|path, _| {
            if path.starts_with("/api/tags/") {
                return (503, "application/json", vec![]);
            }
            let body = if path.starts_with("/api/documents/?") {
                r#"{"count":1,"results":[{"id":1,"tags":[1]}]}"#
            } else if path.starts_with("/api/documents/1/") {
                r#"{"id":1,"tags":[1]}"#
            } else {
                r#"{"id":2,"tags":[]}"#
            };
            (200, "application/json", body.as_bytes().to_vec())
        })
        .await?;
        assert!(matches!(
            transport.list_documents(&cfg, &creds, None, FIRST, &allow).await,
            Err(PluginError::Unavailable(err)) if err.to_string().contains("503")
        ));
        cfg.include_tags.clear();
        assert!(matches!(
            transport.list_documents(&cfg, &creds, None, FIRST, &allow).await,
            Err(PluginError::Unavailable(err)) if err.to_string().contains("503")
        ));
        assert!(matches!(
            transport.test_connection(&cfg, &creds, &allow).await,
            Err(PluginError::Unavailable(err)) if err.to_string().contains("503")
        ));
        assert!(matches!(
            transport
                .get_document(&cfg, &creds, PaperlessDocId::try_new(1)?, &allow)
                .await,
            Err(PluginError::Unavailable(err)) if err.to_string().contains("503")
        ));
        assert!(
            transport
                .get_document(&cfg, &creds, PaperlessDocId::try_new(2)?, &allow)
                .await?
                .tags
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn live_transport_tests_lists_previews_and_downloads_pdf() -> anyhow::Result<()> {
        let base_url = spawn_mock_paperless_server(|path, auth| {
            if auth != "Token secret-paperless-tok" {
                return (401, "application/json", b"{\"detail\":\"Invalid token\"}".to_vec());
            }
            if path.starts_with("/api/tags/") {
                let body = r#"{"count":2,"next":null,"results":[{"id":1,"name":"Taxes"},{"id":2,"name":"Insurance"}]}"#;
                (200, "application/json", body.as_bytes().to_vec())
            } else if path.starts_with("/api/correspondents/") {
                let body = r#"{"count":1,"next":null,"results":[{"id":7,"name":"IRS"}]}"#;
                (200, "application/json", body.as_bytes().to_vec())
            } else if path.starts_with("/api/document_types/") {
                let body = r#"{"count":1,"next":null,"results":[{"id":3,"name":"Tax Return"}]}"#;
                (200, "application/json", body.as_bytes().to_vec())
            } else if path.starts_with("/api/documents/418/download/") {
                (200, "application/pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n".to_vec())
            } else if path.starts_with("/api/documents/419/download/") {
                (200, "text/html", b"<html>not a pdf</html>".to_vec())
            } else if path.starts_with("/api/documents/420/") {
                (302, "text/plain", Vec::new())
            } else if path.starts_with("/api/documents/418/") {
                let body = r#"{"id":418,"title":"2025 Federal Tax Return","correspondent":7,"document_type":3,"tags":[1],"created":"2026-04-12T10:00:00Z","archive_serial_number":1042,"original_file_name":"2025_form_1040.pdf","content":"Form 1040 OCR text body"}"#;
                (200, "application/json", body.as_bytes().to_vec())
            } else if path.starts_with("/api/documents/") {
                let body = r#"{"count":2,"next":null,"results":[{"id":418,"title":"2025 Federal Tax Return","correspondent":7,"document_type":3,"tags":[1],"created":"2026-04-12T10:00:00Z","archive_serial_number":1042,"original_file_name":"2025_form_1040.pdf"}]}"#;
                (200, "application/json", body.as_bytes().to_vec())
            } else {
                (404, "application/json", b"{}".to_vec())
            }
        })
        .await?;

        let transport = LivePaperlessTransport;
        let cfg = PaperlessSettings {
            base_url,
            default_tags: vec!["paperless".to_string()],
            include_tags: vec!["taxes".to_string()],
            save_pdf: false,
            sync_mode: SyncMode::Manual,
        };
        let creds = PaperlessLogin {
            api_token: PaperlessToken::new("secret-paperless-tok".into()),
        };
        let allow = vec!["127.0.0.1".parse::<Host>()?];

        // 1. test_connection
        let test_res = transport.test_connection(&cfg, &creds, &allow).await?;
        assert_eq!(test_res.document_count, 2);
        assert_eq!(test_res.tags, vec!["Insurance", "Taxes"]);

        // 2. list_documents resolves correspondent/type/tags and filters by include_tags
        let list_res = transport
            .list_documents(&cfg, &creds, Some("1040"), FIRST, &allow)
            .await?;
        assert_eq!(list_res.documents.len(), 1);
        let doc = &list_res.documents[0];
        assert_eq!(doc.doc_id.get(), 418);
        assert_eq!(doc.title, "2025 Federal Tax Return");
        assert_eq!(doc.correspondent.as_deref(), Some("IRS"));
        assert_eq!(doc.document_type.as_deref(), Some("Tax Return"));
        assert_eq!(doc.tags, vec!["Taxes"]);
        assert_eq!(doc.archive_serial_number, Some(1042));

        // 3. get_document includes OCR content
        let doc_418 = PaperlessDocId::try_new(418)?;
        let detail = transport
            .get_document(&cfg, &creds, doc_418, &allow)
            .await?;
        assert_eq!(detail.content, "Form 1040 OCR text body");

        let prepared = prepare_paperless_document_for_import(
            PluginUuid::now_v7(),
            "test",
            &cfg,
            &detail,
            None,
            &[],
        )?;
        assert_eq!(prepared.title, detail.title);
        assert_eq!(prepared.files[0].text, detail.content);
        assert!(!prepared.body.contains("OCR text"));
        assert!(!prepared.body.contains("2025_form_1040.pdf"));

        let mut imported = detail.clone();
        let full = "界".repeat(DocumentTitle::MAX_CHARS);
        imported.title = format!("  \n{full}\textra");
        let prepared = prepare_paperless_document_for_import(
            PluginUuid::now_v7(),
            "test",
            &cfg,
            &imported,
            None,
            &[],
        )?;
        assert_eq!(prepared.title, full);

        let blank = PaperlessDocumentDetail {
            title: " \n\t ".into(),
            ..detail
        };
        let prepare = |title| {
            prepare_paperless_document_for_import(
                PluginUuid::now_v7(),
                "test",
                &cfg,
                &blank,
                title,
                &[],
            )
        };
        assert_eq!(prepare(None)?.title, "Paperless document #418");
        assert_eq!(
            prepare(Some(DocumentTitle::try_new("Custom title")?))?.title,
            "Custom title"
        );

        // 4. download_document_pdf accepts valid %PDF- and rejects non-PDF
        let pdf = transport
            .download_document_pdf(&cfg, &creds, doc_418, &allow)
            .await?;
        assert!(pdf.bytes.starts_with(b"%PDF-"));
        assert_eq!(pdf.filename, "paperless-doc-418.pdf");

        let bad_pdf = transport
            .download_document_pdf(&cfg, &creds, PaperlessDocId::try_new(419)?, &allow)
            .await;
        assert!(matches!(bad_pdf, Err(PluginError::WrongFile(_))));

        // 5. Redirects are never followed
        let redirect_err = transport
            .get_document(&cfg, &creds, PaperlessDocId::try_new(420)?, &allow)
            .await;
        assert!(matches!(
            redirect_err,
            Err(PluginError::Unavailable(ref err)) if err.to_string().contains("redirect")
        ));

        // 6. Wrong token returns clean 401 error without leaking token
        let bad_creds = PaperlessLogin {
            api_token: PaperlessToken::new("wrong-token-value".into()),
        };
        let auth_err = transport.test_connection(&cfg, &bad_creds, &allow).await;
        let Err(err) = auth_err else {
            anyhow::bail!("expected auth failure");
        };
        assert!(!err.to_string().contains("wrong-token-value"));
        assert!(err.to_string().contains("401"));
        Ok(())
    }
}
