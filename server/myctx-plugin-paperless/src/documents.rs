use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroU32;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use myctx_plugin_api::{DocumentDetails, PluginError, Reason};
use myctx_types::PaperlessDocId;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::server::{MAX_JSON_BYTES, Server, TIMEOUT};

const MAX_LIST_SIZE: usize = 50;

/// One document of the server, with the names that belong to its numbers.
pub struct Document {
    pub doc_id: PaperlessDocId,
    /// Never empty, and without control characters.
    pub title: String,
    pub created: Option<Timestamp>,
    /// What the file says.
    pub text: String,
    pub details: DocumentDetails,
}

#[derive(Default)]
pub struct Found {
    pub documents: Vec<Document>,
    pub has_more: bool,
}

/// Which part of a list to get. The size stays the same for all pages of it.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Place {
    pub page: NonZeroU32,
    pub size: usize,
}

type Names = HashMap<u64, String>;

impl Server {
    /// How many documents there are, and the names of all tags.
    pub async fn count_and_tags(&self) -> Result<(u64, Vec<String>), PluginError> {
        let answer = self
            .json("documents/", &[("page_size", "1".to_owned())])
            .await?;
        let page: Page<RawDocument> = read(&answer, "documents")?;
        let tags: BTreeSet<_> = self.tags(None).await?.into_values().collect();
        Ok((page.count, tags.into_iter().collect()))
    }

    /// The newest first. With `include_tags`, only documents that have one of them.
    pub async fn list(
        &self,
        include_tags: &[String],
        text: Option<&str>,
        place: Place,
    ) -> Result<Found, PluginError> {
        let mut query = vec![
            // Many documents have the same day, and pages need one order.
            ("ordering", "-created,-id".to_owned()),
            ("page_size", place.size.clamp(1, MAX_LIST_SIZE).to_string()),
            ("page", place.page.to_string()),
        ];
        let text = text.map(str::trim).filter(|text| !text.is_empty());
        query.extend(text.map(|text| ("query", text.to_owned())));

        // Only a filter needs the tags before the documents.
        let filter = if include_tags.is_empty() {
            None
        } else {
            let tags = self.tags(None).await?;
            let wanted: BTreeSet<_> = tags
                .iter()
                .filter(|(_, name)| include_tags.contains(&name.to_lowercase()))
                .map(|(&id, _)| id)
                .collect();
            if wanted.is_empty() {
                return Ok(Found::default());
            }
            let ids: Vec<_> = wanted.iter().map(u64::to_string).collect();
            query.push(("tags__id__in", ids.join(",")));
            Some((tags, wanted))
        };

        let (answer, correspondents, document_types) = tokio::join!(
            self.json("documents/", &query),
            self.names_if_known("correspondents"),
            self.names_if_known("document_types"),
        );
        let answer = match answer {
            // Documents were deleted since the page before.
            Err(PluginError::NotFound) if place.page > NonZeroU32::MIN => {
                return Ok(Found::default());
            }
            answer => answer?,
        };
        let mut page: Page<RawDocument> = read(&answer, "documents list")?;
        let tags = match filter {
            Some((tags, wanted)) => {
                // A server or a proxy can ignore the filter, and the person must not see the other documents.
                page.results
                    .retain(|raw| raw.tags.iter().any(|id| wanted.contains(id)));
                tags
            }
            None => {
                let used = page.results.iter().flat_map(|raw| raw.tags.iter().copied());
                self.tags(Some(used.collect())).await?
            }
        };
        Ok(Found {
            has_more: page.next.is_some(),
            documents: page
                .results
                .into_iter()
                .map(|raw| raw.named(&correspondents, &document_types, &tags))
                .collect::<Result<_, _>>()?,
        })
    }

    pub async fn document(&self, doc_id: PaperlessDocId) -> Result<Document, PluginError> {
        let path = format!("documents/{doc_id}/");
        let (answer, correspondents, document_types) = tokio::join!(
            self.json(&path, &[]),
            self.names_if_known("correspondents"),
            self.names_if_known("document_types"),
        );
        let raw: RawDocument = read(&answer?, "document detail")?;
        if raw.id != doc_id.get() {
            return Err(PluginError::unavailable(
                Reason::Other,
                format!(
                    "Paperless-ngx answered with document {} instead of {doc_id}.",
                    raw.id
                ),
            ));
        }
        let tags = self.tags(Some(raw.tags.iter().copied().collect())).await?;
        raw.named(&correspondents, &document_types, &tags)
    }

    /// These names only decorate a document, so it is shown without them if the server does not say them.
    async fn names_if_known(&self, resource: &str) -> Names {
        match self.names(resource, 1).await {
            Ok((page, _)) => page.names().collect(),
            Err(error) => {
                tracing::warn!(resource, %error, "Paperless names unavailable; continuing without them");
                Names::new()
            }
        }
    }

    /// One page of names, and how many bytes it had.
    async fn names(
        &self,
        resource: &str,
        page: usize,
    ) -> Result<(Page<RawName>, usize), PluginError> {
        let query = [("page_size", "100".to_owned()), ("page", page.to_string())];
        let answer = self.json(&format!("{resource}/"), &query).await?;
        Ok((read(&answer, resource)?, answer.len()))
    }

    /// All tags, or only the wanted ones, and then no more pages than they need.
    async fn tags(&self, mut wanted: Option<BTreeSet<u64>>) -> Result<Names, PluginError> {
        if wanted.as_ref().is_some_and(BTreeSet::is_empty) {
            return Ok(Names::new());
        }
        timeout(TIMEOUT, async {
            let mut names = Names::new();
            let mut page_number = 1;
            let mut seen = 0;
            let mut remaining = MAX_JSON_BYTES;
            loop {
                // The answer also has the address of the next page, but it can lead to another server.
                let (page, size) = self.names("tags", page_number).await?;
                remaining = remaining.checked_sub(size).ok_or_else(|| {
                    PluginError::TooLarge(
                        "Paperless-ngx tag lookup exceeded the JSON size limit.".into(),
                    )
                })?;
                seen += page.results.len() as u64;
                let has_more = page.next.is_some();
                let count = page.count;
                let empty = page.results.is_empty();
                names.extend(
                    page.names()
                        .filter(|(id, _)| wanted.as_mut().is_none_or(|wanted| wanted.remove(id))),
                );
                if wanted.as_ref().is_some_and(BTreeSet::is_empty) {
                    return Ok(names);
                }
                // A complete list has one name for each tag.
                if wanted.is_none() && names.len() as u64 != seen {
                    return Err(PluginError::unavailable(
                        Reason::Other,
                        "Paperless-ngx returned duplicate tag IDs or missing tag names.",
                    ));
                }
                if !has_more && wanted.is_none() && (count == 0 || seen == count) {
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
}

fn read<T: DeserializeOwned>(answer: &[u8], what: &str) -> Result<T, PluginError> {
    serde_json::from_slice(answer).map_err(|_may_repeat_a_document| {
        PluginError::unavailable(
            Reason::Other,
            format!("Paperless-ngx returned an unexpected {what} response."),
        )
    })
}

#[derive(Deserialize)]
struct Page<T> {
    #[serde(default)]
    count: u64,
    #[serde(default)]
    next: Option<IgnoredAny>,
    #[serde(default = "Vec::new")]
    results: Vec<T>,
}

#[derive(Deserialize)]
struct RawName {
    id: u64,
    #[serde(default)]
    name: String,
}

impl Page<RawName> {
    fn names(self) -> impl Iterator<Item = (u64, String)> {
        self.results
            .into_iter()
            .filter_map(|raw| Some((raw.id, not_blank(raw.name)?)))
    }
}

#[derive(Deserialize)]
struct RawDocument {
    id: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    correspondent: Option<u64>,
    #[serde(default)]
    document_type: Option<u64>,
    #[serde(default)]
    tags: Vec<u64>,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    created_date: Option<String>,
    #[serde(default)]
    archive_serial_number: Option<i64>,
    #[serde(default)]
    original_file_name: Option<String>,
    #[serde(default)]
    content: Option<String>,
}

impl RawDocument {
    fn named(
        self,
        correspondents: &Names,
        document_types: &Names,
        tags: &Names,
    ) -> Result<Document, PluginError> {
        let doc_id = PaperlessDocId::try_new(self.id).map_err(|_out_of_range| {
            PluginError::unavailable(
                Reason::Other,
                "Paperless-ngx returned an invalid document ID outside 1..=999999999999.",
            )
        })?;
        let title = self.title.chars().filter(|c| !c.is_control()).collect();
        let tags: BTreeSet<_> = self.tags.iter().filter_map(|id| tags.get(id)).collect();
        Ok(Document {
            doc_id,
            title: not_blank(title).unwrap_or_else(|| format!("Paperless document #{doc_id}")),
            created: self
                .created
                .as_deref()
                .and_then(date)
                .or_else(|| self.created_date.as_deref().and_then(date)),
            text: self.content.unwrap_or_default(),
            details: DocumentDetails {
                correspondent: self
                    .correspondent
                    .and_then(|id| correspondents.get(&id).cloned()),
                document_type: self
                    .document_type
                    .and_then(|id| document_types.get(&id).cloned()),
                tags: tags.into_iter().cloned().collect(),
                original_file_name: self.original_file_name.and_then(not_blank),
                external_uri: format!("paperless:doc/{doc_id}"),
                archive_serial_number: self.archive_serial_number,
            },
        })
    }
}

fn not_blank(text: String) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// A date and time, or a date alone. Without an offset it counts as UTC.
fn date(text: &str) -> Option<Timestamp> {
    let text = text.trim();
    text.parse().ok().or_else(|| {
        TimeZone::UTC
            .to_timestamp(text.parse::<DateTime>().ok()?)
            .ok()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;

    use super::*;
    use crate::fake_server::connect;

    const FIRST: Place = Place {
        page: NonZeroU32::MIN,
        size: 10,
    };

    fn ok(body: &str) -> (u16, Vec<u8>) {
        (200, body.as_bytes().to_vec())
    }

    fn is_503<T>(answer: Result<T, PluginError>) -> bool {
        matches!(answer, Err(PluginError::Unavailable(why)) if why.to_string().contains("503"))
    }

    #[test]
    fn a_date_can_have_a_time_and_an_offset() {
        let read = |text: &str| date(text).map(|date| date.to_string());
        let expected = |text: &str| Some(text.to_owned());
        assert_eq!(
            read("2026-03-15T14:30:00+02:00"),
            expected("2026-03-15T12:30:00Z")
        );
        assert_eq!(read(" 2026-03-15 "), expected("2026-03-15T00:00:00Z"));
        assert_eq!(
            read("2026-03-15T08:15:22"),
            expected("2026-03-15T08:15:22Z")
        );
        assert_eq!(read(""), None);
        assert_eq!(read("not-a-date"), None);
    }

    #[test]
    fn a_document_always_has_a_title() -> anyhow::Result<()> {
        let title = |title: &str| {
            let raw: RawDocument = serde_json::from_value(json!({ "id": 7, "title": title }))?;
            let none = Names::new();
            anyhow::Ok(raw.named(&none, &none, &none)?.title)
        };
        assert_eq!(title("  \nLease\t2026 ")?, "Lease2026");
        assert_eq!(title(" \n\u{7} ")?, "Paperless document #7");
        Ok(())
    }

    #[tokio::test]
    async fn numbers_get_their_names() -> anyhow::Result<()> {
        let server = connect(|path| {
            ok(if path.starts_with("/api/tags/") {
                r#"{"count":2,"results":[{"id":1,"name":"Taxes"},{"id":2,"name":"Insurance"}]}"#
            } else if path.starts_with("/api/correspondents/") {
                r#"{"results":[{"id":7,"name":"IRS"}]}"#
            } else if path.starts_with("/api/document_types/") {
                r#"{"results":[{"id":3,"name":"Tax Return"}]}"#
            } else if path.starts_with("/api/documents/418/") {
                r#"{"id":418,"title":"2025 Return","correspondent":7,"document_type":3,"tags":[1,2],"created_date":"2026-04-12","archive_serial_number":1042,"original_file_name":" ","content":"Form 1040"}"#
            } else {
                r#"{"count":2}"#
            })
        })
        .await?;
        let document = server.document(PaperlessDocId::try_new(418)?).await?;
        assert_eq!(document.title, "2025 Return");
        assert_eq!(document.text, "Form 1040");
        assert_eq!(document.created, Some("2026-04-12T00:00:00Z".parse()?));
        let details = document.details;
        assert_eq!(details.correspondent.as_deref(), Some("IRS"));
        assert_eq!(details.document_type.as_deref(), Some("Tax Return"));
        assert_eq!(details.tags, ["Insurance", "Taxes"]);
        assert_eq!(details.original_file_name, None);
        assert_eq!(details.external_uri, "paperless:doc/418");
        assert_eq!(details.archive_serial_number, Some(1042));
        let tags = vec!["Insurance".to_owned(), "Taxes".to_owned()];
        assert_eq!(server.count_and_tags().await?, (2, tags));
        Ok(())
    }

    #[tokio::test]
    async fn another_document_than_the_one_asked_for_is_an_error() -> anyhow::Result<()> {
        let server = connect(|_| ok(r#"{"id":7,"title":"Lease"}"#)).await?;
        let shown = server.document(PaperlessDocId::try_new(7)?).await?;
        assert_eq!(shown.title, "Lease");
        let other = server.document(PaperlessDocId::try_new(418)?).await;
        assert!(matches!(other, Err(PluginError::Unavailable(_))));
        Ok(())
    }

    #[tokio::test]
    async fn a_list_goes_on_after_a_page() -> anyhow::Result<()> {
        let server = connect(|path| {
            if path.contains("page=3") {
                return (404, br#"{"detail":"Invalid page."}"#.to_vec());
            }
            ok(if !path.starts_with("/api/documents/") {
                r#"{"results":[]}"#
            } else if path.contains("ordering=-created%2C-id&page_size=10&page=2") {
                r#"{"count":11,"next":null,"results":[{"id":8,"tags":[]}]}"#
            } else {
                r#"{"count":11,"next":"page2","results":[{"id":7,"tags":[]}]}"#
            })
        })
        .await?;
        for (page, doc_ids, has_more) in
            [(1, vec![7], true), (2, vec![8], false), (3, vec![], false)]
        {
            let place = Place {
                page: page.try_into()?,
                ..FIRST
            };
            let found = server.list(&[], None, place).await?;
            let ids: Vec<_> = found.documents.iter().map(|one| one.doc_id.get()).collect();
            assert_eq!((ids, found.has_more), (doc_ids, has_more), "page {page}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_list_without_a_filter_loads_only_the_tags_that_it_shows() -> anyhow::Result<()> {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let server = connect(move |path| {
            ok(if path.starts_with("/api/tags/") {
                count.fetch_add(1, Ordering::Relaxed);
                if path.contains("page=2") {
                    return (503, Vec::new());
                }
                r#"{"count":2,"next":"page2","results":[{"id":1,"name":"Trip"}]}"#
            } else if path.starts_with("/api/documents/") && path.contains("query=untagged") {
                r#"{"count":1,"results":[{"id":7,"tags":[]}]}"#
            } else if path.starts_with("/api/documents/") {
                r#"{"count":1,"results":[{"id":8,"tags":[1]}]}"#
            } else {
                r#"{"results":[]}"#
            })
        })
        .await?;
        let untagged = server.list(&[], Some(" untagged "), FIRST).await?;
        assert_eq!(untagged.documents[0].doc_id.get(), 7);
        assert_eq!(requests.load(Ordering::Relaxed), 0);
        let tagged = server.list(&[], Some(" "), FIRST).await?;
        assert_eq!(tagged.documents[0].details.tags, ["Trip"]);
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_filter_needs_the_complete_list_of_tags() -> anyhow::Result<()> {
        for tags in [
            r#"{"count":2,"results":[{"id":1,"name":"Travel"}]}"#,
            r#"{"count":1,"results":[{"id":1,"name":" "}]}"#,
            r#"{"results":[{"id":1,"name":"Trip"},{"id":1,"name":"Travel"}]}"#,
        ] {
            let server = connect(move |_| ok(tags)).await?;
            let refused = server.list(&["missing".to_owned()], None, FIRST).await;
            assert!(
                matches!(refused, Err(PluginError::Unavailable(_))),
                "{tags}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn tags_can_be_on_several_pages() -> anyhow::Result<()> {
        let server = connect(|path| {
            ok(if path.starts_with("/api/documents/1/") {
                r#"{"id":1,"tags":[1,2]}"#
            } else if path.starts_with("/api/documents/2/") {
                r#"{"id":2,"tags":[3]}"#
            } else if path.starts_with("/api/documents/?") && path.contains("tags__id__in=2") {
                r#"{"count":1,"results":[{"id":4,"tags":[2]}]}"#
            } else if path.starts_with("/api/tags/") && path.contains("page=2") {
                r#"{"count":2,"results":[{"id":2,"name":"Trip"}]}"#
            } else if path.starts_with("/api/tags/") {
                r#"{"count":2,"next":"https://example.com/ignored","results":[{"id":1,"name":"Travel"}]}"#
            } else {
                r#"{"results":[]}"#
            })
        })
        .await?;
        let document = server.document(PaperlessDocId::try_new(1)?).await?;
        assert_eq!(document.details.tags, ["Travel", "Trip"]);
        assert_eq!(server.count_and_tags().await?.1, ["Travel", "Trip"]);
        let found = server.list(&["trip".to_owned()], None, FIRST).await?;
        assert_eq!(found.documents.len(), 1);
        assert_eq!(found.documents[0].doc_id.get(), 4);
        let unknown = server.list(&["missing".to_owned()], None, FIRST).await?;
        assert!(unknown.documents.is_empty() && !unknown.has_more);
        // Nobody knows tag 3.
        let incomplete = server.document(PaperlessDocId::try_new(2)?).await;
        assert!(matches!(incomplete, Err(PluginError::Unavailable(_))));
        Ok(())
    }

    #[tokio::test]
    async fn a_filter_also_works_if_the_server_ignores_it() -> anyhow::Result<()> {
        let server = connect(|path| {
            ok(if path.starts_with("/api/documents/") {
                r#"{"count":9,"next":"page2","results":[{"id":4,"tags":[1,2]},{"id":5,"tags":[1]},{"id":6}]}"#
            } else {
                r#"{"count":2,"results":[{"id":1,"name":"Travel"},{"id":2,"name":"Trip"}]}"#
            })
        })
        .await?;
        let found = server.list(&["trip".to_owned()], None, FIRST).await?;
        let ids: Vec<_> = found.documents.iter().map(|one| one.doc_id.get()).collect();
        assert_eq!((ids, found.has_more), (vec![4], true));
        Ok(())
    }

    #[tokio::test]
    async fn a_test_of_the_connection_reads_a_document() -> anyhow::Result<()> {
        let server = connect(|path| {
            ok(if path.starts_with("/api/documents/") {
                r#"{"count":1,"results":[{"id":"seven"}]}"#
            } else {
                r#"{"results":[]}"#
            })
        })
        .await?;
        let refused = server.count_and_tags().await;
        assert!(matches!(refused, Err(PluginError::Unavailable(_))));
        Ok(())
    }

    #[tokio::test]
    async fn a_document_is_never_shown_without_its_tags() -> anyhow::Result<()> {
        let server = connect(|path| {
            if !path.starts_with("/api/documents/") {
                return (503, Vec::new());
            }
            ok(if path.starts_with("/api/documents/?") {
                r#"{"count":1,"results":[{"id":1,"tags":[1]}]}"#
            } else if path.starts_with("/api/documents/1/") {
                r#"{"id":1,"tags":[1]}"#
            } else {
                r#"{"id":2,"tags":[]}"#
            })
        })
        .await?;
        assert!(is_503(server.list(&["trip".to_owned()], None, FIRST).await));
        assert!(is_503(server.list(&[], None, FIRST).await));
        assert!(is_503(server.count_and_tags().await));
        assert!(is_503(server.document(PaperlessDocId::try_new(1)?).await));
        // The other names are missing here too, but only decorate it.
        let untagged = server.document(PaperlessDocId::try_new(2)?).await?;
        assert!(untagged.details.tags.is_empty());
        Ok(())
    }
}
