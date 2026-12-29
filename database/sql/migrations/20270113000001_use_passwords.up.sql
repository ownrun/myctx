-- It starts off for all assistants, because a list of logins says a lot about a person.
ALTER TABLE context.agents
ADD COLUMN use_passwords boolean DEFAULT false NOT NULL,
ADD CONSTRAINT agents_use_passwords CHECK (
  NOT use_passwords OR NOT selected_only AND client_id IS DISTINCT FROM 'external-as'
);
