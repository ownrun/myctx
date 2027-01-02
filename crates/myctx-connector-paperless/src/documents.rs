use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroU32;
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use myctx_connector_api::{ConnectorError, DocumentDetails, Query, Reason};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::doc_id::PaperlessDocId;
use crate::server::{MAX_JSON_BYTES, Server, TIMEOUT, size};

const NAMES_PER_PAGE: usize = 100;
/// An assistant waits only 30 seconds for everything.
const EXTRA_NAMES_TIMEOUT: Duration = Duration::from_secs(5);

/// One document of the server, with the names that belong to its numbers.
pub struct Document {
    pub doc_id: PaperlessDocId,
    /// Never empty, and without control characters.
    pub title: String,
    pub created: Option<Timestamp>,
    /// What the file says. In a list only the start of it.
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

/// Without this, a list has the whole text of each document, and a few long ones exceed [`MAX_JSON_BYTES`].
fn short_texts() -> (&'static str, String) {
    ("truncate_content", "true".to_owned())
}

type Names = HashMap<u64, String>;

struct DocumentNames {
    correspondents: Names,
    document_types: Names,
    tags: Names,
}

impl Server {
    /// How many documents there are, and the names of all tags.
    pub async fn count_and_tags(&self) -> Result<(u64, Vec<String>), ConnectorError> {
        let answer = self
            .first_page(
                "documents/",
                &[("page_size", "1".to_owned()), short_texts()],
            )
            .await?;
        let page: Page<RawDocument> = read(&answer, "documents")?;
        let tags: BTreeSet<_> = self.names("tags", None).await?.into_values().collect();
        Ok((page.count, tags.into_iter().collect()))
    }

    /// The newest first. With `include_tags`, only documents that have one of them.
    pub async fn list(
        &self,
        include_tags: &[String],
        text: Option<&str>,
        place: Place,
    ) -> Result<Found, ConnectorError> {
        let mut query = vec![
            // Many documents have the same day, and pages need one order.
            ("ordering", "-created,-id".to_owned()),
            (
                "page_size",
                place.size.clamp(1, Query::MAX_LIMIT).to_string(),
            ),
            ("page", place.page.to_string()),
            short_texts(),
        ];
        let text = text.map(str::trim).filter(|text| !text.is_empty());
        query.extend(text.map(|text| ("query", text.to_owned())));

        // Only a filter needs the tags before the documents.
        let filter = if include_tags.is_empty() {
            None
        } else {
            let tags = self.names("tags", None).await?;
            let wanted: BTreeSet<_> = tags
                .iter()
                .filter(|(_, name)| include_tags.contains(&name.to_lowercase()))
                .map(|(&id, _)| id)
                .collect();
            if wanted.is_empty() {
                return Ok(Found::default());
            }
            query.push(("tags__id__in", join(&wanted)));
            Some((tags, wanted))
        };

        let answer = if place.page == NonZeroU32::MIN {
            self.first_page("documents/", &query).await?
        } else {
            match self.json("documents/", &query).await {
                // Documents were deleted since the page before.
                Err(ConnectorError::NotFound) => return Ok(Found::default()),
                answer => answer?,
            }
        };
        let mut page: Page<RawDocument> = read(&answer, "documents list")?;
        let all_tags = filter.map(|(tags, wanted)| {
            // A server or a proxy can ignore the filter, and the person must not see the other documents.
            page.results
                .retain(|raw| raw.tags.iter().any(|id| wanted.contains(id)));
            tags
        });
        let names = self.names_of(&page.results, all_tags).await?;
        Ok(Found {
            has_more: page.next.is_some(),
            documents: page
                .results
                .into_iter()
                .map(|raw| raw.named(&names))
                .collect::<Result<_, _>>()?,
        })
    }

    pub async fn document(&self, doc_id: PaperlessDocId) -> Result<Document, ConnectorError> {
        let path = format!("documents/{doc_id}/");
        let raw: RawDocument = read(&self.json(&path, &[]).await?, "document detail")?;
        if raw.id != doc_id.get() {
            return Err(ConnectorError::unavailable(
                Reason::Other,
                format!(
                    "Paperless-ngx answered with document {} instead of {doc_id}.",
                    raw.id
                ),
            ));
        }
        let names = self.names_of(std::slice::from_ref(&raw), None).await?;
        raw.named(&names)
    }

    /// The names that these documents need. `all_tags` are the tags if the caller has them already.
    async fn names_of(
        &self,
        documents: &[RawDocument],
        all_tags: Option<Names>,
    ) -> Result<DocumentNames, ConnectorError> {
        let correspondents = documents.iter().filter_map(|raw| raw.correspondent);
        let document_types = documents.iter().filter_map(|raw| raw.document_type);
        let tags = async {
            let mut tags = all_tags.unwrap_or_default();
            // The filter can be older than a tag on a document. Ask once for the missing names.
            // Paperless can also show a document without letting this person see all its tags.
            let missing = documents
                .iter()
                .flat_map(|raw| &raw.tags)
                .copied()
                .filter(|id| !tags.contains_key(id))
                .collect();
            tags.extend(self.names("tags", Some(missing)).await?);
            Ok::<_, ConnectorError>(tags)
        };
        let (tags, correspondents, document_types) = tokio::join!(
            tags,
            self.names_if_known("correspondents", correspondents.collect()),
            self.names_if_known("document_types", document_types.collect()),
        );
        Ok(DocumentNames {
            correspondents,
            document_types,
            tags: tags?,
        })
    }

    /// These names only decorate a document, so it is shown without those that the server does not say. It also hides the
    /// ones that the person may not see.
    async fn names_if_known(&self, resource: &str, wanted: BTreeSet<u64>) -> Names {
        let mut found = Names::new();
        let reading = self.read_names(resource, Some(wanted), EXTRA_NAMES_TIMEOUT, &mut found);
        if let Err(error) = reading.await {
            tracing::warn!(resource, %error, "Some Paperless-ngx names unavailable; continuing without them");
        }
        found
    }

    /// The complete list of names, or as many of the wanted ones as the server has.
    async fn names(
        &self,
        resource: &str,
        wanted: Option<BTreeSet<u64>>,
    ) -> Result<Names, ConnectorError> {
        let mut found = Names::new();
        self.read_names(resource, wanted, TIMEOUT, &mut found)
            .await?;
        Ok(found)
    }

    /// After an error, `found` has the names of the pages before it.
    async fn read_names(
        &self,
        resource: &str,
        mut wanted: Option<BTreeSet<u64>>,
        time_limit: Duration,
        found: &mut Names,
    ) -> Result<(), ConnectorError> {
        // More of them could make the address too long. Paperless-ngx before 2.0 ignores this for some lists, so the
        // answer can still have others and more pages.
        let only = wanted
            .as_ref()
            .filter(|wanted| wanted.len() <= NAMES_PER_PAGE)
            .map(|wanted| ("id__in", join(wanted)));
        let path = format!("{resource}/");
        timeout(time_limit, async {
            let mut page_number = 1;
            let mut seen = 0;
            let mut remaining = MAX_JSON_BYTES;
            loop {
                if wanted.as_ref().is_some_and(BTreeSet::is_empty) {
                    return Ok(());
                }
                let mut query = vec![
                    ("page_size", NAMES_PER_PAGE.to_string()),
                    ("page", page_number.to_string()),
                ];
                query.extend(only.clone());
                // The answer also has the address of the next page, but it can lead to another server.
                let answer = if page_number == 1 {
                    self.first_page(&path, &query).await?
                } else {
                    self.json(&path, &query).await?
                };
                remaining = remaining.checked_sub(answer.len()).ok_or_else(|| {
                    ConnectorError::TooLarge(format!(
                        "The list of {resource} of Paperless-ngx is larger than {}.",
                        size(MAX_JSON_BYTES)
                    ))
                })?;
                let page: Page<RawName> = read(&answer, resource)?;
                seen += page.results.len() as u64;
                let count = page.count;
                let is_last =
                    page.next.is_none() || page.results.is_empty() || (count != 0 && seen >= count);
                let has_more = page.next.is_some();
                found.extend(
                    page.names()
                        .filter(|(id, _)| wanted.as_mut().is_none_or(|wanted| wanted.remove(id))),
                );
                if wanted.is_none() {
                    // A complete list has one name for each number.
                    if found.len() as u64 != seen {
                        return Err(ConnectorError::unavailable(
                            Reason::Other,
                            format!(
                                "Paperless-ngx returned duplicate {resource} IDs or missing names."
                            ),
                        ));
                    }
                    if is_last && (has_more || (count != 0 && seen != count)) {
                        return Err(incomplete(resource));
                    }
                }
                if is_last {
                    return Ok(());
                }
                page_number += 1;
            }
        })
        .await
        .map_err(|_elapsed| {
            ConnectorError::unavailable(
                Reason::TimedOut,
                format!("Paperless-ngx {resource} lookup timed out."),
            )
        })?
    }
}

fn incomplete(resource: &str) -> ConnectorError {
    ConnectorError::unavailable(
        Reason::Other,
        format!("Paperless-ngx returned an incomplete list of {resource}."),
    )
}

fn join(ids: &BTreeSet<u64>) -> String {
    let ids: Vec<_> = ids.iter().map(u64::to_string).collect();
    ids.join(",")
}

fn read<T: DeserializeOwned>(answer: &[u8], what: &str) -> Result<T, ConnectorError> {
    serde_json::from_slice(answer).map_err(|_may_repeat_a_document| {
        ConnectorError::unavailable(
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
    fn named(self, names: &DocumentNames) -> Result<Document, ConnectorError> {
        let doc_id = PaperlessDocId::try_new(self.id).map_err(|error| {
            ConnectorError::unavailable(
                Reason::Other,
                format!("Paperless-ngx returned an invalid document: {error}."),
            )
        })?;
        let title = self.title.chars().filter(|c| !c.is_control()).collect();
        let tags: BTreeSet<_> = self
            .tags
            .iter()
            .filter_map(|id| names.tags.get(id))
            .collect();
        Ok(Document {
            doc_id,
            title: not_blank(title).unwrap_or_else(|| format!("Paperless document #{doc_id}")),
            // Before Paperless-ngx 2.16, `created` is midnight in the time zone of the server, often the day before in UTC.
            created: self
                .created_date
                .as_deref()
                .and_then(date)
                .or_else(|| self.created.as_deref().and_then(date)),
            text: self.content.unwrap_or_default(),
            details: DocumentDetails {
                correspondent: self
                    .correspondent
                    .and_then(|id| names.correspondents.get(&id).cloned()),
                document_type: self
                    .document_type
                    .and_then(|id| names.document_types.get(&id).cloned()),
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
pub(crate) fn date(text: &str) -> Option<Timestamp> {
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

    use rstest::rstest;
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

    fn is_503<T>(answer: Result<T, ConnectorError>) -> bool {
        matches!(answer, Err(ConnectorError::Unavailable(why)) if why.to_string().contains("503"))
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
            let none = DocumentNames {
                correspondents: Names::new(),
                document_types: Names::new(),
                tags: Names::new(),
            };
            anyhow::Ok(raw.named(&none)?.title)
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
        assert!(matches!(other, Err(ConnectorError::Unavailable(_))));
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
                matches!(refused, Err(ConnectorError::Unavailable(_))),
                "{tags}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_filter_finds_new_tags_and_skips_hidden_names() -> anyhow::Result<()> {
        let lookups = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&lookups);
        let server = connect(move |path| {
            ok(if path.starts_with("/api/tags/") && path.split('&').any(|part| part == "id__in=3%2C4") {
                count.fetch_add(1, Ordering::Relaxed);
                // Tag 3 was just added. Tag 4 belongs to somebody else.
                r#"{"count":1,"results":[{"id":3,"name":"Train"}]}"#
            } else if path.starts_with("/api/tags/") {
                r#"{"count":1,"results":[{"id":1,"name":"Trip"}]}"#
            } else {
                // The last document did not match. Its tags need no lookup.
                r#"{"results":[{"id":7,"tags":[1,3,4]},{"id":8,"tags":[1]},{"id":9,"tags":[5]}]}"#
            })
        })
        .await?;
        let found = server.list(&["trip".to_owned()], None, FIRST).await?;
        assert_eq!(lookups.load(Ordering::Relaxed), 1);
        assert_eq!(found.documents.len(), 2);
        assert_eq!(found.documents[0].details.tags, ["Train", "Trip"]);
        assert_eq!(found.documents[1].details.tags, ["Trip"]);
        let unfiltered = server.list(&[], None, FIRST).await?;
        assert_eq!(unfiltered.documents.len(), 3);
        assert_eq!(unfiltered.documents[0].details.tags, ["Trip"]);
        assert!(unfiltered.documents[2].details.tags.is_empty());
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
        // A shared document can have a tag that the person cannot see.
        let shared = server.document(PaperlessDocId::try_new(2)?).await?;
        assert!(shared.details.tags.is_empty());
        Ok(())
    }

    /// The first page has other names, as if the server were older and ignored which ones we want.
    #[rstest]
    #[case::new_server(false)]
    #[case::old_server(true)]
    #[tokio::test]
    async fn a_name_can_be_on_a_later_page(#[case] is_old: bool) -> anyhow::Result<()> {
        let server = connect(move |path| {
            ok(if path.starts_with("/api/documents/") {
                r#"{"count":2,"results":[{"id":1,"correspondent":101,"document_type":102},{"id":2,"correspondent":103}]}"#
            } else if is_old && !path.contains("page=2") {
                r#"{"count":102,"next":"page2","results":[{"id":1,"name":"Another"}]}"#
            } else if path.starts_with("/api/correspondents/") && path.contains("id__in=101%2C103") {
                // This person may not see 103.
                r#"{"results":[{"id":101,"name":"Oakwood Realty"}]}"#
            } else if path.starts_with("/api/document_types/") && path.contains("id__in=102") {
                r#"{"results":[{"id":102,"name":"Contract"}]}"#
            } else {
                "unexpected"
            })
        })
        .await?;
        let found = server.list(&[], None, FIRST).await?;
        let names: Vec<_> = found
            .documents
            .iter()
            .map(|one| {
                let details = &one.details;
                (
                    details.correspondent.as_deref(),
                    details.document_type.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [(Some("Oakwood Realty"), Some("Contract")), (None, None)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_later_page_that_fails_leaves_the_names_before_it() -> anyhow::Result<()> {
        let server = connect(|path| {
            if path.contains("page=2") {
                return (503, Vec::new());
            }
            ok(if path.starts_with("/api/documents/") {
                r#"{"count":2,"results":[{"id":1,"correspondent":7},{"id":2,"correspondent":101}]}"#
            } else {
                r#"{"count":101,"next":"page2","results":[{"id":7,"name":"Oakwood Realty"}]}"#
            })
        })
        .await?;
        let found = server.list(&[], None, FIRST).await?;
        let names: Vec<_> = found
            .documents
            .into_iter()
            .map(|one| one.details.correspondent)
            .collect();
        assert_eq!(names, [Some("Oakwood Realty".to_owned()), None]);
        Ok(())
    }

    #[tokio::test]
    async fn a_server_that_repeats_a_page_is_not_asked_for_long() -> anyhow::Result<()> {
        let server = connect(|_| ok(r#"{"next":"again","results":[{"id":7,"name":"Oakwood"}]}"#));
        let server = server.await?;
        let mut found = Names::new();
        let wanted = Some([7, 101].into());
        let ended = server
            .read_names("correspondents", wanted, Duration::from_secs(1), &mut found)
            .await;
        assert!(
            matches!(ended, Err(ConnectorError::Unavailable(why)) if why.reason == Reason::TimedOut)
        );
        assert_eq!(found, Names::from([(7, "Oakwood".to_owned())]));
        Ok(())
    }

    #[tokio::test]
    async fn too_many_names_for_one_address_are_read_page_by_page() -> anyhow::Result<()> {
        let server = connect(|path| {
            if path.contains("id__in") {
                return (414, Vec::new());
            }
            let ids = if path.contains("page=2") {
                101..=101
            } else {
                1..=100
            };
            let names: Vec<_> = ids
                .map(|id| json!({ "id": id, "name": format!("tag{id}") }))
                .collect();
            let next = (!path.contains("page=2")).then_some("page2");
            let page = json!({ "count": 101, "next": next, "results": names });
            (200, page.to_string().into_bytes())
        })
        .await?;
        let names = server.names("tags", Some((1..=101).collect())).await?;
        assert_eq!(names.len(), 101);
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
        assert!(matches!(refused, Err(ConnectorError::Unavailable(_))));
        Ok(())
    }

    #[rstest]
    #[case::old_server(
        r#"{"id":1,"created":"2026-04-12T00:00:00+02:00","created_date":"2026-04-12"}"#
    )]
    #[case::new_server(r#"{"id":1,"created":"2026-04-12","created_date":"2026-04-12"}"#)]
    #[case::one_field(r#"{"id":1,"created":"2026-04-12"}"#)]
    #[tokio::test]
    async fn a_document_keeps_its_day(#[case] answer: &'static str) -> anyhow::Result<()> {
        let server = connect(move |_| ok(answer)).await?;
        let document = server.document(PaperlessDocId::try_new(1)?).await?;
        assert_eq!(document.created, Some("2026-04-12T00:00:00Z".parse()?));
        Ok(())
    }

    #[tokio::test]
    async fn long_texts_do_not_break_a_list() -> anyhow::Result<()> {
        let server = connect(|path| {
            if !path.starts_with("/api/documents/") {
                return ok(r#"{"results":[]}"#);
            }
            let length = if path.contains("truncate_content=true") {
                550
            } else {
                MAX_JSON_BYTES
            };
            let documents = [json!({ "id": 1, "content": "a".repeat(length) })];
            let page = json!({ "count": 1, "results": documents });
            (200, page.to_string().into_bytes())
        })
        .await?;
        assert_eq!(server.list(&[], None, FIRST).await?.documents.len(), 1);
        assert_eq!(server.count_and_tags().await?.0, 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_wrong_url_is_not_a_missing_document() -> anyhow::Result<()> {
        let server = connect(|_| (404, Vec::new())).await?;
        let is_wrong_url = |error: Option<ConnectorError>| matches!(error, Some(ConnectorError::Invalid(text)) if text.contains("`api/") && text.contains("Check the URL"));
        assert!(is_wrong_url(server.count_and_tags().await.err()));
        assert!(is_wrong_url(server.list(&[], None, FIRST).await.err()));
        assert!(is_wrong_url(server.names("tags", None).await.err()));
        let missing = server.document(PaperlessDocId::try_new(1)?).await;
        assert!(matches!(missing, Err(ConnectorError::NotFound)));
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_tag_request_stops_the_list_and_the_document() -> anyhow::Result<()> {
        let server = connect(|path| {
            if !path.starts_with("/api/documents/") {
                return (503, Vec::new());
            }
            ok(if path.starts_with("/api/documents/?") {
                r#"{"count":1,"results":[{"id":1,"tags":[1]}]}"#
            } else if path.starts_with("/api/documents/1/") {
                r#"{"id":1,"tags":[1]}"#
            } else {
                r#"{"id":2,"correspondent":1,"document_type":1,"tags":[]}"#
            })
        })
        .await?;
        assert!(is_503(server.list(&["trip".to_owned()], None, FIRST).await));
        assert!(is_503(server.list(&[], None, FIRST).await));
        assert!(is_503(server.count_and_tags().await));
        assert!(is_503(server.document(PaperlessDocId::try_new(1)?).await));
        // The other names are missing here too, but only decorate it.
        let untagged = server.document(PaperlessDocId::try_new(2)?).await?;
        let details = untagged.details;
        assert_eq!((details.correspondent, details.document_type), (None, None));
        Ok(())
    }
}
