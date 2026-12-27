-- The name of an assistant that reported none comes from its client ID.
BEGIN;

DO $$
DECLARE
  t record;
  label text;
BEGIN
  FOR t IN SELECT * FROM (VALUES
    ('app', 'app'),
    ('https://www.app.example/client.json', 'app.example'),
    ('dyn$one', 'Registered app'),
    (repeat('a', 65), 'Registered app'),
    (' app ', 'Registered app'),
    (E'app\n', 'Registered app'),
    (E'https://app\t.example/', 'Registered app'),
    ('https://' || repeat('a', 65) || '/', 'Registered app')
  ) AS cases (client_id, name) LOOP
    label := context.agent_label(uuidv7(), repeat('a', 64), t.client_id, NULL)::context.agent_name;
    ASSERT label = t.name, format('client %L is called %L', t.client_id, label);
  END LOOP;
END;
$$;

ROLLBACK;
