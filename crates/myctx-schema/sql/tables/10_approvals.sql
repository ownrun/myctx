-- What assistants asked for, and what the person allowed or denied.

-- A row is a question about one record, and later its answer. Rows with one question_id were asked together.
-- An assistant learns question_id for the link to the question, and never the ID of a row.
-- reported_name is only a hint to show. Nothing is decided by it, and it is not in the log.
CREATE TABLE context.record_grants (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  question_id uuid DEFAULT gen_random_uuid() NOT NULL,
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  -- What the assistant asked for, and what the person chose. Without an approval, level is empty.
  asked context.record_level NOT NULL,
  level context.record_level,
  denied_at timestamptz,
  why context.audit_reason,
  reported_name context.agent_name,
  asked_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  -- How long the question waits. After a denial, how long the assistant cannot ask again.
  answer_until timestamptz DEFAULT clock_timestamp() + '1 day'::interval NOT NULL,
  granted_at timestamptz,
  -- Empty in an approval: until the person ends it.
  ends_at timestamptz,
  last_read_at timestamptz,
  -- Only for an app that cannot be identified: the token that asked.
  binding text CHECK (binding <> ''),
  CONSTRAINT record_grants_agent FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT record_grants_level CHECK (asked <> 'find' AND level <> 'find'),
  CONSTRAINT record_grants_answer CHECK (
    num_nonnulls(level, granted_at) <> 1 AND num_nonnulls(level, denied_at) < 2
    AND (level IS NOT NULL OR ends_at IS NULL)
  )
);
-- An assistant that may read a record can still ask to edit it, so a question or denial is beside the approval.
CREATE UNIQUE INDEX record_grants_one ON context.record_grants (
  user_id, agent_id, record_id, coalesce(binding, ''), (level IS NULL)
);
CREATE INDEX record_grants_record ON context.record_grants (record_id, user_id);
CREATE INDEX record_grants_question ON context.record_grants (question_id);
ALTER TABLE context.record_grants ENABLE ROW LEVEL SECURITY;

-- A change that an assistant asked for and that only the person can allow. The server makes it when the person
-- allows it, so the assistant never gets the right. It holds no text of a record.
CREATE TABLE context.action_requests (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  -- The settings of the assistant when it asked. After a change of them the request does not count.
  access_revision bigint NOT NULL,
  -- AssistantAction in the server, and the records and the circle that it names. The name of a person is null in it.
  action jsonb NOT NULL,
  records uuid[] NOT NULL,
  circle context.circle_name,
  why context.audit_reason,
  reported_name context.agent_name,
  asked_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  -- The end of what is true now: the question waits, the denial holds, or the assistant can get the result.
  answer_until timestamptz DEFAULT clock_timestamp() + '1 day'::interval NOT NULL,
  denied_at timestamptz,
  done_at timestamptz,
  -- The person that the action names. The name can change before the answer, and somebody else can take it.
  person uuid REFERENCES context.users (id) ON DELETE CASCADE,
  -- Of the records, in their order: when the assistant asked, and from right after the change once it is done.
  revisions integer[] DEFAULT '{}' NOT NULL,
  -- The rest of the result: records that were like this already, and attached files that were not named.
  unchanged uuid[] DEFAULT '{}' NOT NULL,
  files_left_out uuid[] DEFAULT '{}' NOT NULL,
  -- After a deletion: the last day in the trash.
  purge_at timestamptz,
  -- Of the records those where somebody keeps a higher role, and of the files those that the person could not change.
  kept uuid[] DEFAULT '{}' NOT NULL,
  files_stuck uuid[] DEFAULT '{}' NOT NULL,
  -- The ordered list of items for a click, sealed for this request, and the account revision the assistant read.
  item_list context.sealed_value,
  account_revision timestamptz,
  -- After the click, one change ID per item in the same order. A null entry means the person kept that item.
  item_changes uuid[],
  CONSTRAINT action_requests_agent FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT action_requests_answer CHECK (num_nonnulls(denied_at, done_at) < 2)
);
CREATE INDEX action_requests_agent ON context.action_requests (user_id, agent_id);
ALTER TABLE context.action_requests ENABLE ROW LEVEL SECURITY;

-- All replicas use the same MAC key. Only the auth service can read it.
CREATE TABLE mcp.approval_binding_key (
  singleton boolean DEFAULT TRUE PRIMARY KEY CHECK (singleton),
  key_bytes bytea NOT NULL CHECK (octet_length(key_bytes) = 32)
);

-- Events that an old migration logged as Console actions. The original events stay as they were.
CREATE TABLE mcp.approval_audit_corrections (
  event_id bigint PRIMARY KEY REFERENCES mcp.auth_audit_log (id) ON DELETE CASCADE
);

INSERT INTO mcp.approval_binding_key (key_bytes)
VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));
