//! What an assistant needs to know first: who the person is, and what there is.
use std::collections::HashMap;

use myctx_access::circles::{CircleMemberRow, load_members_by_circle};
use myctx_access::{
    MemberOrder, MyCircleRow, WhoamiRow, load_my_circles, load_my_level, load_whoami,
    may_use_plugins_in_tx, only_selected_in_tx,
};
use myctx_caller::{Caller, ServiceError};
use myctx_types::{CircleName, RecordLevel};

use crate::Search;
use crate::documents::catalog::{
    CatalogRow, ExpiringDocumentRow, PrefixSummary, RecentDocumentRow, load_catalog,
    load_expiring_soon, load_prefixes_in_tx, load_recent_documents,
};

#[derive(Debug)]
pub struct Orientation {
    pub who: WhoamiRow,
    /// What the person lets this assistant do with ordinary records without asking.
    pub level: RecordLevel,
    pub selected_only: bool,
    pub use_plugins: bool,
    pub circles: Vec<MyCircleRow>,
    pub members_by_circle: HashMap<CircleName, Vec<CircleMemberRow>>,
    pub tags: Vec<CatalogRow>,
    pub tags_truncated: bool,
    pub prefixes: Vec<PrefixSummary>,
    pub recent: Vec<RecentDocumentRow>,
    pub expiring: Vec<ExpiringDocumentRow>,
    pub expiring_has_more: bool,
}

/// `space` narrows the tags, prefixes and records. With a `recent_limit` of zero there are no recent documents.
pub async fn orientation(
    Search { pools, .. }: &Search,
    caller: &Caller,
    space: Option<&str>,
    tag_limit: u32,
    recent_limit: u32,
    expiring_days: i32,
) -> Result<Orientation, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let who = load_whoami(tx).await?;
    let level = load_my_level(tx).await?;
    let selected_only = only_selected_in_tx(tx).await?;
    let use_plugins = may_use_plugins_in_tx(tx).await?;
    let circles = load_my_circles(tx).await?;
    let (members_by_circle, _) =
        load_members_by_circle(tx, None, None, MemberOrder::UsernameAsc).await?;
    let (tags, tags_truncated) = load_catalog(tx, space, tag_limit).await?;
    let prefixes = load_prefixes_in_tx(tx, space).await?;
    let recent = if recent_limit > 0 {
        load_recent_documents(tx, space, recent_limit).await?
    } else {
        Vec::new()
    };
    let (expiring, expiring_has_more) = load_expiring_soon(tx, space, expiring_days).await?;
    Ok(Orientation {
        who,
        level,
        selected_only,
        use_plugins,
        circles,
        members_by_circle,
        tags,
        tags_truncated,
        prefixes,
        recent,
        expiring,
        expiring_has_more,
    })
}
