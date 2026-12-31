//! Questions of assistants to a person, the answers, and the names of assistants.
use std::collections::HashMap;

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_types::{
    AgentId, AgentName, ApprovalTime, AskStatus, AuditReason, AuthScope, CircleName,
    ConnectedAccountName, ConnectedAccountUuid, QuestionUuid, RecordKind, RecordLevel,
    RecordPrefix, RecordText, RecordUuid, Sha256Hex, SpaceName, StoredOidcIssuer, Username,
    VersionUuid,
};
use serde::Deserialize;
use sqlx::Row;
use sqlx::types::Json;

use crate::Database;
use crate::access::{DocumentCircleRow, DocumentMemberRow, MemberOrder, load_document_acl_rows};
use crate::tx::UserTx;
use crate::{
    RowEntityUuid, RowTimestamp, RowValidated, collect_entity_uuids, from_sqlx, to_raw_uuids,
};

/// The most that an approval can give the assistant `g` for the record `r`, as a number like that of
/// `context.my_level`. The rights of the sign-in count only while a token is valid, because the next one can have others.
macro_rules! most_level {
    () => {
        "(SELECT least(CASE WHEN context.my_record_access(r.id) >= CASE WHEN r.archived_at IS NULL THEN 2 ELSE 3 END
              THEN 3 ELSE 2 END, max(CASE
            WHEN CASE r.kind WHEN 'file' THEN 'vault:write' ELSE 'context:write' END = ANY(s.scopes) THEN 3
            WHEN CASE r.kind WHEN 'file' THEN 'vault:read' ELSE 'context:read' END = ANY(s.scopes) THEN 2 ELSE 1 END))
          FROM context.agent_scopes s WHERE s.user_id = g.user_id AND s.agent_id = g.agent_id AND s.expires_at > now())"
    };
}

/// The answer for one record that an assistant asked for.
#[derive(Debug, Clone)]
pub struct AskedRecord {
    pub id: RecordUuid,
    pub status: AskStatus,
    /// What the assistant may do with it if it is approved.
    pub level: Option<RecordLevel>,
    /// The end of the approval, of the question or of the denial.
    pub ends_at: Option<Timestamp>,
    pub question: Option<QuestionUuid>,
}

/// Ask the person for up to 20 records. One question covers all that are not answered yet.
pub async fn ask_access(
    Database { pools }: &Database,
    caller: &Caller,
    read: &[RecordUuid],
    edit: &[RecordUuid],
    why: Option<AuditReason>,
) -> Result<Vec<AskedRecord>, ServiceError> {
    let (read, edit) = (to_raw_uuids(read), to_raw_uuids(edit));
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let asked = sqlx::query("SELECT * FROM context.ask_access($1, $2, $3)")
                    .bind(read)
                    .bind(edit)
                    .bind(why.as_ref().map(AuditReason::as_str))
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)?
                    .into_iter()
                    .map(|row| {
                        Ok(AskedRecord {
                            id: row.entity_uuid("record_id")?,
                            status: row.validated("status")?,
                            level: row.opt_validated("level")?,
                            ends_at: row.opt_timestamp("ends_at"),
                            question: row.opt_entity_uuid("question_id")?,
                        })
                    })
                    .collect::<Result<Vec<_>, ServiceError>>()?;
                check_scopes(tx, &asked).await?;
                Ok(asked)
            })
        })
        .await
}

/// Tell the assistant which scopes it has to ask for first. The error also takes back the question for the others.
async fn check_scopes(tx: &mut UserTx, asked: &[AskedRecord]) -> Result<(), ServiceError> {
    let (ids, levels): (Vec<_>, Vec<_>) = asked
        .iter()
        .filter(|record| record.status == AskStatus::NotAllowed)
        .map(|record| (record.id.into_uuid(), record.level.map(RecordLevel::as_str)))
        .unzip();
    if ids.is_empty() {
        return Ok(());
    }
    // Another assistant or a new sign-in cannot help a person who may only read it.
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT s.scope FROM unnest($1::uuid[], $2::text[]) a (id, level)
         JOIN context.records r ON r.id = a.id
         CROSS JOIN LATERAL unnest(CASE r.kind WHEN 'file' THEN ARRAY['vault:read', 'vault:write']
           ELSE ARRAY['context:read', 'context:write'] END) WITH ORDINALITY s (scope, position)
         WHERE (s.position = 1 OR a.level = 'edit') AND NOT context.has_scope(s.scope)
           AND (a.level <> 'edit' OR context.my_record_access(r.id) >= 2)
         ORDER BY s.scope",
    )
    .bind(ids)
    .bind(levels)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if missing.is_empty() {
        return Ok(());
    }
    let scopes = missing
        .iter()
        .map(|scope| scope.parse())
        .collect::<Result<Vec<AuthScope>, _>>()
        .map_err(|err| ServiceError::Internal(err.into()))?;
    Err(ServiceError::insufficient_scope(&scopes))
}

/// One version of a record that the assistant may open only with an approval.
#[derive(Debug, Clone)]
pub struct ApprovedRecord {
    pub record_id: RecordUuid,
    pub version_id: VersionUuid,
    pub version: i32,
    pub title: String,
    pub body: RecordText,
    pub tags: Option<Vec<String>>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub mime_type: Option<String>,
    pub external_uri: Option<String>,
    pub size_bytes: Option<i64>,
    pub checksum: Option<Sha256Hex>,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    /// Missing for the current version.
    pub replaced_at: Option<Timestamp>,
}

/// An approved record whose text may still be encrypted. Only [`Self::open`] gives it, so nobody takes a missing text
/// for an empty one.
pub struct SealedApprovedRecord {
    record: ApprovedRecord,
    text: ApprovedText,
}

enum ApprovedText {
    Readable(RecordText),
    Sealed(Vec<u8>),
}

impl SealedApprovedRecord {
    /// `open_sealed` opens the encrypted text of the record with this ID. A readable text does not need it.
    pub fn open(
        mut self,
        open_sealed: impl FnOnce(RecordUuid, Vec<u8>) -> Result<RecordText, ServiceError>,
    ) -> Result<ApprovedRecord, ServiceError> {
        self.record.body = match self.text {
            ApprovedText::Readable(text) => text,
            ApprovedText::Sealed(sealed) => open_sealed(self.record.record_id, sealed)?,
        };
        Ok(self.record)
    }
}

/// Read a record with an approval that is in force, and log it. It needs a transaction that can write, and locks the
/// approval, so call it after a save. With an approval, a version that is not there is `NOT_FOUND`.
pub async fn read_approved(
    tx: &mut UserTx,
    id: RecordUuid,
    version: Option<i32>,
) -> Result<Option<SealedApprovedRecord>, ServiceError> {
    let approved: Option<SealedApprovedRecord> =
        sqlx::query("SELECT * FROM context.read_approved($1, $2)")
            .bind(id.as_uuid())
            .bind(version)
            .fetch_optional(&mut **tx)
            .await
            .map_err(from_sqlx)?
            .map(|row| {
                let record = ApprovedRecord {
                    record_id: row.entity_uuid("record_id")?,
                    version_id: row.entity_uuid("version_id")?,
                    version: row.get("version"),
                    title: row.get("title"),
                    body: RecordText::default(),
                    tags: row.get("tags"),
                    starts_on: row.opt_timestamp("starts_on"),
                    ends_on: row.opt_timestamp("ends_on"),
                    mime_type: row.get("mime_type"),
                    external_uri: row.get("external_uri"),
                    size_bytes: row.get("size_bytes"),
                    checksum: row.opt_validated("checksum")?,
                    changed_at: row.timestamp("changed_at"),
                    changed_by: row.get("changed_by"),
                    actor_app: row.get("actor_app"),
                    change_reason: row.get("change_reason"),
                    replaced_at: row.opt_timestamp("replaced_at"),
                };
                let text = match row.try_get("sealed").map_err(from_sqlx)? {
                    Some(sealed) => ApprovedText::Sealed(sealed),
                    None => ApprovedText::Readable(row.validated("body")?),
                };
                Ok::<_, ServiceError>(SealedApprovedRecord { record, text })
            })
            .transpose()?;
    if approved.is_none() && version.is_some() {
        let has_approval: bool = sqlx::query_scalar("SELECT context.my_grant($1) IS NOT NULL")
            .bind(id.as_uuid())
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
        if has_approval {
            return Err(ServiceError::tool(
                ErrorCode::NotFound,
                "Requested version not found.",
            ));
        }
    }
    Ok(approved)
}

/// Whether an approval to read a record is in force. This counts as a read and is logged, but loads no text or file.
pub async fn use_approval(tx: &mut UserTx, id: RecordUuid) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM context.read_approved($1))")
        .bind(id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// Log that somebody opened a version of a sensitive record in the console.
pub async fn log_opened(tx: &mut UserTx, version: VersionUuid) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.log_opened($1)")
        .bind(version.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RecordRead {
    pub read_at: Timestamp,
    pub person: Username,
    /// Missing once the version is gone.
    pub version: Option<i32>,
    pub actor_app: Option<String>,
    /// Missing if a person read it in the console.
    pub agent_id: Option<String>,
    pub agent_name: Option<AgentName>,
}

/// Who opened a sensitive record, for its owners in the console.
pub async fn record_reads(
    Database { pools }: &Database,
    caller: &Caller,
    record: RecordUuid,
) -> Result<Vec<RecordRead>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    sqlx::query("SELECT * FROM context.record_reads($1)")
        .bind(record.as_uuid())
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(|row| {
            Ok(RecordRead {
                read_at: row.timestamp("read_at"),
                person: row.validated("person")?,
                version: row.get("version"),
                actor_app: row.get("actor_app"),
                agent_id: row.get("agent_id"),
                agent_name: row.opt_validated("agent_name")?,
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Question {
    pub id: QuestionUuid,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub reported_name: Option<String>,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    /// Nobody can tell this app apart from others.
    pub unidentified: bool,
    pub why: Option<String>,
    pub asked_at: Timestamp,
    pub answer_until: Timestamp,
    pub records: Vec<QuestionRecord>,
}

#[derive(Debug, Clone)]
pub struct QuestionRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub sensitive: bool,
    pub archived: bool,
    pub asked: RecordLevel,
    /// An approval for more than this would have no effect.
    pub most: RecordLevel,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
}

/// A question that waits for the person, without its records.
#[derive(Debug, Clone)]
pub struct OpenQuestion {
    pub id: QuestionUuid,
    pub agent_id: AgentId,
    pub agent_name: String,
    /// How many records it is still about. Missing if it asks for a change.
    pub records: Option<i64>,
    pub asked_at: Timestamp,
    pub answer_until: Timestamp,
}

/// All questions that wait for the person, the newest first.
pub async fn open_questions(
    Database { pools }: &Database,
    caller: &Caller,
) -> Result<Vec<OpenQuestion>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    sqlx::query(
        "SELECT q.question_id, g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS agent_name,
                count(*) AS records, max(q.asked_at) AS asked_at, min(q.answer_until) AS answer_until
         FROM context.record_grants q
         JOIN context.agents g USING (user_id, agent_id)
         JOIN context.records r ON r.id = q.record_id
         WHERE q.level IS NULL AND q.denied_at IS NULL
         GROUP BY q.question_id, g.agent_id, agent_name
         UNION ALL
         SELECT q.id, g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app'), NULL, q.asked_at, q.answer_until
         FROM context.action_requests q JOIN context.agents g USING (user_id, agent_id)
         WHERE context.request_open(q)
         ORDER BY asked_at DESC, question_id",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(OpenQuestion {
            id: row.entity_uuid("question_id")?,
            agent_id: row.validated("agent_id")?,
            agent_name: row.get("agent_name"),
            records: row.get("records"),
            asked_at: row.timestamp("asked_at"),
            answer_until: row.timestamp("answer_until"),
        })
    })
    .collect()
}

/// A question that waits for the person, with the records that they can still see. `None` once it is answered, its
/// time is over, or it belongs to somebody else.
pub async fn question(
    Database { pools }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<Question>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(
        concat!(
            "SELECT g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS agent_name,
                q.reported_name, g.client_id, g.issuer, g.client_id = 'external-as' AS unidentified,
                q.why, q.asked_at, q.answer_until,
                r.id, r.kind, r.title, r.space, r.prefix, r.sensitive, r.archived_at IS NOT NULL AS archived, q.asked,
                CASE WHEN ",
            most_level!(),
            " >= 3 THEN 'edit' ELSE 'read' END AS most
             FROM context.record_grants q
             JOIN context.agents g USING (user_id, agent_id)
             JOIN context.records r ON r.id = q.record_id
             WHERE q.question_id = $1 AND q.level IS NULL AND q.denied_at IS NULL
             ORDER BY r.kind, lower(r.title), r.id"
        ),
    )
    .bind(id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let mut records = Vec::with_capacity(rows.len());
    for row in &rows {
        let record: RecordUuid = row.entity_uuid("id")?;
        let (members, circles) =
            load_document_acl_rows(tx, record, MemberOrder::RoleThenUsername).await?;
        records.push(QuestionRecord {
            id: record,
            kind: row.validated("kind")?,
            title: row.get("title"),
            space: row.validated("space")?,
            prefix: row.validated("prefix")?,
            sensitive: row.get("sensitive"),
            archived: row.get("archived"),
            asked: row.validated("asked")?,
            most: row.validated("most")?,
            members,
            circles,
        });
    }
    Ok(Some(Question {
        id,
        agent_id: first.validated("agent_id")?,
        agent_name: first.get("agent_name"),
        reported_name: first.get("reported_name"),
        client: first.get("client_id"),
        issuer: first.validated("issuer")?,
        unidentified: first.get("unidentified"),
        why: first.get("why"),
        asked_at: first.timestamp("asked_at"),
        answer_until: first.timestamp("answer_until"),
        records,
    }))
}

/// Allow some records of a question and deny the others for a day. Returns those that were allowed, or `None` if the
/// question is no longer open.
pub async fn answer_question(
    Database { pools }: &Database,
    caller: &Caller,
    id: QuestionUuid,
    allow: Vec<(RecordUuid, RecordLevel, ApprovalTime)>,
) -> Result<Option<Vec<RecordUuid>>, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let ids: Vec<_> = allow.iter().map(|(id, ..)| id.into_uuid()).collect();
                let levels: Vec<_> = allow.iter().map(|(_, level, _)| level.as_str()).collect();
                let times: Vec<_> = allow.iter().map(|(.., time)| time.as_str()).collect();
                let allowed: Option<Vec<uuid::Uuid>> =
                    sqlx::query_scalar("SELECT context.answer_question($1, $2, $3, $4)")
                        .bind(id.as_uuid())
                        .bind(ids)
                        .bind(levels)
                        .bind(times)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(from_sqlx)?;
                allowed.map(collect_entity_uuids).transpose()
            })
        })
        .await
}

/// What the person allowed or denied one assistant.
#[derive(Debug, Clone)]
pub struct Approval {
    pub record_id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub sensitive: bool,
    /// What it asked for if this is a denial.
    pub level: RecordLevel,
    pub ends_at: Option<Timestamp>,
    pub decided_at: Timestamp,
    pub last_read_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Default)]
pub struct Approvals {
    pub approvals: Vec<Approval>,
    /// Without the limit.
    pub total: i64,
    pub denied: Vec<Approval>,
    pub denied_requests: Vec<DeniedRequest>,
    /// It cannot ask for anything until then, because the person denied too much.
    pub paused_until: Option<Timestamp>,
}

/// A change that the person denied.
#[derive(Debug, Clone)]
pub struct DeniedRequest {
    /// It was about what the assistant may do.
    pub about_rights: bool,
    /// It was about a secret in a password manager.
    pub about_password: bool,
    /// The connected account that the assistant wanted to use, if it is still there.
    pub account: Option<ConnectedAccountName>,
    pub circle: Option<CircleName>,
    /// Those that the person can still see.
    pub titles: Vec<String>,
    pub ends_at: Timestamp,
}

/// Like [`approvals`], for several assistants in their order.
pub async fn approvals_by_agent(
    Database { pools }: &Database,
    caller: &Caller,
    agents: &[AgentId],
    limit: Option<u32>,
) -> Result<Vec<Approvals>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let mut found = Vec::with_capacity(agents.len());
    for agent in agents {
        found.push(approvals_in_tx(&mut tx, agent, limit).await?);
    }
    Ok(found)
}

/// What the person decided about an assistant and still holds, last used first. `limit` cuts only the approvals.
pub async fn approvals(
    Database { pools }: &Database,
    caller: &Caller,
    agent: &AgentId,
    limit: Option<u32>,
) -> Result<Approvals, ServiceError> {
    approvals_in_tx(&mut pools.begin_read_tx(caller).await?, agent, limit).await
}

async fn approvals_in_tx(
    tx: &mut UserTx,
    agent: &AgentId,
    limit: Option<u32>,
) -> Result<Approvals, ServiceError> {
    let rows = sqlx::query(
        "SELECT g.record_id, r.kind, r.title, r.space, r.sensitive, coalesce(g.level, g.asked) AS level,
                g.denied_at IS NOT NULL AS denied,
                CASE WHEN g.denied_at IS NULL THEN g.ends_at ELSE g.answer_until END AS ends_at,
                coalesce(g.granted_at, g.denied_at) AS decided_at, g.last_read_at
         FROM context.record_grants g JOIN context.records r ON r.id = g.record_id
         WHERE g.agent_id = $1 AND (g.level IS NOT NULL OR g.denied_at IS NOT NULL)
         ORDER BY greatest(g.last_read_at, g.granted_at, g.denied_at) DESC, g.record_id",
    )
    .bind(agent.as_str())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let denied_requests = sqlx::query(
        "SELECT q.circle, q.action ->> 'do' = 'set_assistant_access' AS about_rights,
                q.action ->> 'do' = 'show_password' AS about_password, (
           SELECT c.name FROM ingest.connected_accounts c
           WHERE q.action ->> 'do' = 'use_account' AND c.id::text = q.action ->> 'connected_account_id') AS account,
           q.answer_until, ARRAY(
           SELECT r.title::text FROM unnest(q.records) WITH ORDINALITY x (id, position)
           JOIN context.records r ON r.id = x.id ORDER BY x.position) AS titles
         FROM context.action_requests q WHERE q.agent_id = $1 AND q.denied_at IS NOT NULL ORDER BY q.denied_at DESC",
    )
    .bind(agent.as_str())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(DeniedRequest {
            about_rights: row.get("about_rights"),
            about_password: row.get("about_password"),
            account: row.opt_validated("account")?,
            circle: row.opt_validated("circle")?,
            titles: row.get("titles"),
            ends_at: row.timestamp("answer_until"),
        })
    })
    .collect::<Result<_, ServiceError>>()?;
    let paused_until = sqlx::query(
        "SELECT context.agent_paused_until(a) AS until FROM context.agents a WHERE a.agent_id = $1",
    )
    .bind(agent.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .and_then(|row| row.opt_timestamp("until"));
    let (denied, approved): (Vec<_>, Vec<_>) = rows.iter().partition(|row| row.get("denied"));
    let map = |row: &sqlx::postgres::PgRow| {
        Ok(Approval {
            record_id: row.entity_uuid("record_id")?,
            kind: row.validated("kind")?,
            title: row.get("title"),
            space: row.validated("space")?,
            sensitive: row.get("sensitive"),
            level: row.validated("level")?,
            ends_at: row.opt_timestamp("ends_at"),
            decided_at: row.timestamp("decided_at"),
            last_read_at: row.opt_timestamp("last_read_at"),
        })
    };
    let shown = limit.map_or(usize::MAX, |limit| limit as usize);
    Ok(Approvals {
        total: approved.len() as i64,
        approvals: approved
            .into_iter()
            .take(shown)
            .map(map)
            .collect::<Result<_, ServiceError>>()?,
        denied: denied
            .into_iter()
            .map(map)
            .collect::<Result<_, ServiceError>>()?,
        denied_requests,
        paused_until,
    })
}

/// End what the person allowed an assistant, for one record or for all. Returns how many approvals there were.
pub async fn end_approvals(
    Database { pools }: &Database,
    caller: &Caller,
    agent: AgentId,
    record: Option<RecordUuid>,
) -> Result<i32, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar(
                    "SELECT context.end_approvals(ARRAY(
                       SELECT id FROM context.record_grants
                       WHERE agent_id = $1 AND ($2::uuid IS NULL OR record_id = $2) AND level IS NOT NULL))",
                )
                .bind(agent.as_str())
                .bind(record.map(RecordUuid::into_uuid))
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)
            })
        })
        .await
}

/// Let an assistant ask again for everything that the person denied. Returns how many denials there were.
pub async fn end_denials(
    Database { pools }: &Database,
    caller: &Caller,
    agent: AgentId,
) -> Result<i32, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT context.end_denials($1)")
                    .bind(agent.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await
}

/// One of the person's assistants that can open a record.
#[derive(Debug, Clone)]
pub struct RecordAgent {
    pub id: AgentId,
    pub name: String,
    /// Read or edit.
    pub level: RecordLevel,
    /// It can do this only because the person approved it.
    pub approved: bool,
    /// The end of the approval. Missing if there is none.
    pub ends_at: Option<Timestamp>,
}

/// Which of the person's assistants can read or edit a record now, for the console. `None` if the person cannot see
/// the record.
pub async fn record_agents(
    Database { pools }: &Database,
    caller: &Caller,
    record: RecordUuid,
) -> Result<Option<Vec<RecordAgent>>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let visible: bool = sqlx::query_scalar("SELECT context.my_record_access($1) >= 1")
        .bind(record.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if !visible {
        return Ok(None);
    }
    sqlx::query(
        concat!(
            "SELECT g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified apps') AS name,
                (ARRAY['read', 'edit'])[can.level - 1] AS level, can.level > can.standing AS approved,
                CASE WHEN can.level > can.standing THEN p.ends_at END AS ends_at
             FROM context.records r JOIN context.agents g ON context.agent_includes(g.agent_id, r.id)
             LEFT JOIN LATERAL (
               SELECT array_position('{find,read,edit}', x.level::text) AS level, x.ends_at FROM context.record_grants x
               WHERE x.record_id = r.id AND x.agent_id = g.agent_id AND x.level IS NOT NULL
               ORDER BY x.level = 'edit' DESC, x.ends_at DESC NULLS FIRST LIMIT 1
             ) p ON true
             CROSS JOIN LATERAL (
               SELECT ",
            most_level!(),
            " AS most, CASE WHEN r.sensitive THEN 1 ELSE array_position(
                 '{find,read,edit}', g.level::text) END AS chosen
             ) l
             CROSS JOIN LATERAL (
               SELECT least(l.most, l.chosen) AS standing, least(l.most, greatest(l.chosen, p.level)) AS level
             ) can
             WHERE r.id = $1 AND g.last_seen IS NOT NULL AND can.level >= 2
             ORDER BY g.last_seen DESC, g.agent_id"
        ),
    )
    .bind(record.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(RecordAgent {
            id: row.validated("agent_id")?,
            name: row.get("name"),
            level: row.validated("level")?,
            approved: row.get("approved"),
            ends_at: row.opt_timestamp("ends_at"),
        })
    })
    .collect::<Result<_, ServiceError>>()
    .map(Some)
}

/// The titles of records and the names of assistants by ID, for the activity list of the person in the console.
/// What the person cannot see is missing.
pub async fn activity_names(
    Database { pools }: &Database,
    caller: &Caller,
    records: &[RecordUuid],
    agents: &[AgentId],
    accounts: &[ConnectedAccountUuid],
) -> Result<HashMap<String, String>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let agents: Vec<&str> = agents.iter().map(AgentId::as_str).collect();
    Ok(sqlx::query_as(
        "SELECT id::text, title::text FROM context.records WHERE id = ANY($1)
         UNION ALL SELECT agent_id::text, coalesce(custom_name, default_name)::text FROM context.agents
         WHERE agent_id = ANY($2) AND default_name IS NOT NULL
         UNION ALL SELECT id::text, name::text FROM ingest.connected_accounts WHERE id = ANY($3)",
    )
    .bind(to_raw_uuids(records))
    .bind(agents)
    .bind(to_raw_uuids(accounts))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .collect())
}

/// A display hint from initialize may be used on another replica. The
/// database scopes it to the authenticated caller, independently of grants.
pub async fn remember_client_name(
    Database { pools }: &Database,
    caller: &Caller,
    name: &str,
) -> Result<(), ServiceError> {
    let is_plain = |c: char| c.is_alphanumeric() || " ._-()/@".contains(c);
    let Some(name) = AgentName::try_new(name)
        .ok()
        .filter(|name| name.as_str().chars().all(is_plain))
        .map(AgentName::into_inner)
    else {
        return Ok(());
    };
    let query = if caller.secret_client().is_some() {
        "SELECT context.remember_agent_name($1)"
    } else {
        "SELECT context.name_agent($1)"
    };
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query(query)
                    .bind(name)
                    .execute(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                Ok(())
            })
        })
        .await
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InactiveAgent {
    pub agent_id: AgentId,
    pub name: String,
}

/// Show retained names independently of the active access directory.
pub async fn inactive_agents(
    Database { pools }: &Database,
    caller: &Caller,
) -> Result<Vec<InactiveAgent>, ServiceError> {
    pools.with_read_tx(caller, |tx| Box::pin(async move {
        let rows: Vec<Json<InactiveAgent>> = sqlx::query_scalar(
            "SELECT jsonb_build_object('agent_id',g.agent_id,'name',coalesce(g.custom_name,g.default_name))
             FROM context.agents g WHERE g.default_name IS NOT NULL AND context.can_forget_agent(g.agent_id)
             ORDER BY lower(coalesce(g.custom_name,g.default_name))"
        ).fetch_all(&mut **tx).await.map_err(from_sqlx)?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    })).await
}

pub async fn forget_agent(
    Database { pools }: &Database,
    caller: &Caller,
    agent: AgentId,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let removed: bool = sqlx::query_scalar("SELECT context.forget_agent($1)")
                    .bind(agent.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                if !removed {
                    return Err(ServiceError::Conflict(
                        "Assistant changed. Refresh and review its access.".into(),
                    ));
                }
                Ok(())
            })
        })
        .await
}

/// For the ID of a person: what they allow their assistants. `09_agents.sql` and `10_approvals.sql` take the same lock.
const AGENTS_LOCK: i64 = 507;

/// Only the name is editable. The registration key and grants stay unchanged.
pub async fn name_agent(
    Database { pools }: &Database,
    caller: &Caller,
    agent: AgentId,
    name: AgentName,
) -> Result<(), ServiceError> {
    let person = caller.user_id().as_uuid().to_string();
    pools.with_write_tx(caller, move |tx| {
        Box::pin(async move {
            // Serialize with the allocation of default names for new registrations.
            tx.lock(&person, AGENTS_LOCK).await?;
            let result = sqlx::query(
                "UPDATE context.agents n SET custom_name = nullif($2, default_name)
                 WHERE agent_id = $1 AND user_id = context.acting_user_id()
                   AND default_name IS NOT NULL AND NOT EXISTS (
                     SELECT FROM context.agents other
                     WHERE other.user_id = n.user_id AND other.agent_id <> n.agent_id
                       AND (lower(other.default_name) = lower($2) OR lower(other.custom_name) = lower($2))
                   )",
            )
            .bind(agent.as_str())
            .bind(name.as_str())
            .execute(&mut **tx).await.map_err(from_sqlx)?;
            if result.rows_affected() != 1 {
                return Err(ServiceError::Conflict(
                    "This name is already in use or the assistant is unavailable.".into(),
                ));
            }
            Ok(())
        })
    }).await
}
