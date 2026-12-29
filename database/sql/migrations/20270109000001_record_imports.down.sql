-- The version before looks for the mails of a conversation in one line of its text.
DO $$
BEGIN
  IF EXISTS (
    SELECT FROM context.record_imports t
    JOIN context.record_imports m ON m.record_id = t.record_id AND m.external_key LIKE 'email:%'
    JOIN context.record_texts x ON x.record_id = t.record_id
    WHERE t.external_key LIKE 'thread:%' AND (
        x.sealed IS NOT NULL
        OR strpos(coalesce(substring(x.body FROM '(?n)^- \*\*Message-Keys:\*\*.*$'), ''), m.external_key) = 0
      )
  ) THEN
    RAISE EXCEPTION 'The version before cannot see which mails a conversation has, if its text is encrypted or does not list them. Restore the backup from before the upgrade'
      USING ERRCODE = '55000';
  END IF;
END;
$$;
DROP TABLE context.record_imports;
