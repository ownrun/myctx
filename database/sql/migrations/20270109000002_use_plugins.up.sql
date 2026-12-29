-- Until now the scopes of the sign-in decided it. It starts off for all assistants, because mail holds login codes.
ALTER TABLE context.agents
ADD COLUMN use_plugins boolean DEFAULT false NOT NULL,
ADD CONSTRAINT agents_use_plugins CHECK (
  NOT use_plugins OR NOT selected_only AND client_id IS DISTINCT FROM 'external-as'
);
