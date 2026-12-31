-- A change that an assistant asked for and that only the person can allow. The server makes it when the person
-- allows it, so the assistant never gets the right. It holds no text of a record.
CREATE TABLE context.action_requests (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  -- The settings of the assistant when it asked. After a change of them the request does not count.
  access_revision bigint NOT NULL,
  -- AssistantAction in the server, and the records and the circle that it names.
  action jsonb NOT NULL,
  records uuid[] NOT NULL,
  circle context.circle_name,
  why context.audit_reason,
  reported_name context.agent_name,
  asked_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  -- The end of what is true now: the question waits, the denial holds, or the assistant can learn that it is done.
  answer_until timestamptz DEFAULT clock_timestamp() + '1 day'::interval NOT NULL,
  denied_at timestamptz,
  done_at timestamptz,
  CONSTRAINT action_requests_agent FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT action_requests_answer CHECK (num_nonnulls(denied_at, done_at) < 2)
);
CREATE INDEX action_requests_agent ON context.action_requests (user_id, agent_id);
ALTER TABLE context.action_requests ENABLE ROW LEVEL SECURITY;
