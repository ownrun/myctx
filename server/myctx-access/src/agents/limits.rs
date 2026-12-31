//! New settings of an assistant, and what they mean in words.
use std::collections::{BTreeMap, BTreeSet};

use myctx_caller::{ErrorCode, ServiceError};
use myctx_transactions::tx::UserTx;
use myctx_transactions::{from_sqlx, to_raw_uuids};
use myctx_types::{
    AgentId, CircleName, NewLimits, RecordLevel, RecordUuid, USE_CONNECTED_ACCOUNTS_ALLOWS,
    USE_PASSWORDS_ALLOWS,
};

use super::{AgentDirectoryEntry, AgentLimits};
use crate::readers::all;

pub async fn assistant_now(
    tx: &mut UserTx,
    id: &AgentId,
) -> Result<AgentDirectoryEntry, ServiceError> {
    super::all(tx)
        .await?
        .into_iter()
        .find(|agent| agent.id == *id)
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "No such assistant."))
}

/// The settings afterwards. Naming circles or records limits the assistant to them.
pub fn merged(now: &AgentDirectoryEntry, new: &NewLimits) -> Result<AgentLimits, ServiceError> {
    let named = new.circles.is_some() || new.records.is_some();
    let selected = new.selected.unwrap_or(now.selected || named);
    if named && !selected {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Name circles and records only for an assistant that is limited to them.",
        ));
    }
    if selected && (new.use_connected_accounts == Some(true) || new.use_passwords == Some(true)) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "An assistant that is limited to a selection cannot use connected accounts or passwords.",
        ));
    }
    Ok(AgentLimits {
        revision: now.revision,
        selected,
        level: new.level.unwrap_or(now.level),
        // What is missing stays, also if the person cannot see it now, such as an archived circle.
        records: new.records.clone(),
        circles: new.circles.clone(),
        // PostgreSQL turns them off with a selection.
        use_connected_accounts: Some(
            !selected
                && new
                    .use_connected_accounts
                    .unwrap_or(now.use_connected_accounts),
        ),
        use_passwords: Some(!selected && new.use_passwords.unwrap_or(now.use_passwords)),
    })
}

/// Old and new settings in words.
pub async fn limit_changes(
    tx: &mut UserTx,
    now: &AgentDirectoryEntry,
    next: &AgentLimits,
) -> Result<Vec<String>, ServiceError> {
    let can = |level: RecordLevel| match level {
        RecordLevel::Find => "only find",
        RecordLevel::Read => "find and read",
        RecordLevel::Edit => "find, read and change",
    };
    // What stays matters too: the same level opens much more without a selection.
    let mut lines = vec![if now.level == next.level {
        format!(
            "It can still {} ordinary documents and files.",
            can(next.level)
        )
    } else {
        format!(
            "It can {} ordinary documents and files. Until now: {}.",
            can(next.level),
            can(now.level)
        )
    }];
    let was = selection(tx, &now.circles, &now.records).await?;
    let will = selection(
        tx,
        next.circles.as_ref().unwrap_or(&now.circles),
        next.records.as_ref().unwrap_or(&now.records),
    )
    .await?;
    match (now.selected, next.selected) {
        (true, false) => {
            lines = vec![
                "It is no longer limited to a selection, and finds everything you can.".into(),
                format!("It can {} ordinary documents and files.", can(next.level)),
            ];
            if next.level == RecordLevel::Edit {
                lines.push(
                    "It can also create and share records, as far as its sign-in allows.".into(),
                );
            }
        }
        // By ID, because two records can have the same title.
        (_, true) if !now.selected || was != will => {
            let names = |selection: &BTreeMap<String, String>| {
                selection.values().cloned().collect::<Vec<_>>()
            };
            lines.push(if will.is_empty() {
                "It finds nothing until you select something for it.".into()
            } else {
                format!("It finds only {}.", all(&names(&will)))
            });
            if now.selected && !was.is_empty() {
                lines.push(format!("Until now it finds only {}.", all(&names(&was))));
            }
        }
        _ if now.level == next.level
            && next.use_connected_accounts == Some(now.use_connected_accounts)
            && next.use_passwords == Some(now.use_passwords) =>
        {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "It has these settings already.",
            ));
        }
        (false, _) => lines.push("It still finds everything you can.".into()),
        (true, _) if will.is_empty() => {
            // What the person selected before can be archived now.
            lines.push("It still finds nothing at the moment.".into());
        }
        (true, _) => lines.push(format!(
            "It still finds only {}.",
            all(&will.values().cloned().collect::<Vec<_>>())
        )),
    }
    lines.extend(
        match (
            now.use_connected_accounts,
            next.use_connected_accounts == Some(true),
        ) {
            (false, true) => Some(USE_CONNECTED_ACCOUNTS_ALLOWS),
            (true, true) => Some("It can still use your mailboxes and Paperless servers."),
            (true, false) => Some("It can no longer use your mailboxes and Paperless servers."),
            (false, false) => None,
        }
        .map(String::from),
    );
    lines.extend(
        match (now.use_passwords, next.use_passwords == Some(true)) {
            (false, true) => Some(USE_PASSWORDS_ALLOWS),
            (true, true) => Some("It can still find logins in your password managers."),
            (true, false) => Some("It can no longer find logins in your password managers."),
            (false, false) => None,
        }
        .map(String::from),
    );
    Ok(lines)
}

/// Circles and titles with their spaces, for the person, by their name or ID.
async fn selection(
    tx: &mut UserTx,
    circles: &[CircleName],
    records: &[RecordUuid],
) -> Result<BTreeMap<String, String>, ServiceError> {
    let found: Vec<(String, String)> = sqlx::query_as(
        "SELECT name::text, 'the circle ' || name FROM context.circles WHERE name = ANY($1)
         UNION ALL
         SELECT id::text, '\"' || title || '\" in ' || space FROM context.records WHERE id = ANY($2)",
    )
    .bind(circles.iter().map(CircleName::as_str).collect::<Vec<_>>())
    .bind(to_raw_uuids(records))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let found: BTreeMap<_, _> = found.into_iter().collect();
    let asked: BTreeSet<String> = circles
        .iter()
        .map(ToString::to_string)
        .chain(records.iter().map(ToString::to_string))
        .collect();
    let missing: Vec<String> = asked
        .into_iter()
        .filter(|name| !found.contains_key(name))
        .collect();
    if !missing.is_empty() {
        let message = format!(
            "There is no circle, document or file {} that you can see.",
            all(&missing)
        );
        return Err(ServiceError::tool(ErrorCode::NotFound, message));
    }
    Ok(found)
}
