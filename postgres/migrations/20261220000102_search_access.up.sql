-- Share the live read threshold of _document_access_for_user between
-- keyword and embedding search. Never accept a caller-supplied grant list.
-- Enrollment, archive state and query filters are separate from this ACL.
CREATE OR REPLACE FUNCTION context._search_access()
RETURNS TABLE(doc uuid, access_level smallint) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid,
           nullif(current_setting('myctx.agent_id',true),'') AS aid
    WHERE context.has_scope('context:read')
  ), caller AS MATERIALIZED (
    SELECT r.uid,r.aid,coalesce(g.selected_only,false) AS limited
    FROM request r LEFT JOIN vault.agents g ON g.user_id=r.uid AND g.agent_id=r.aid
    WHERE r.uid IS NOT NULL AND (r.aid IS NULL OR g.agent_id IS NOT NULL)
  ), grants AS NOT MATERIALIZED (
    SELECT m.document_id,context.role_rank(m.role) AS level FROM caller u JOIN context.document_members m ON m.user_id=u.uid
    WHERE context.role_rank(m.role)>=1
    UNION ALL
    SELECT l.document_id,least(context.role_rank(m.role),context.role_rank(l.access))
    FROM caller u JOIN context.circle_members m ON m.user_id=u.uid
    JOIN context.circles c ON c.name=m.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
    WHERE context.role_rank(m.role)>=1 AND context.role_rank(l.access)>=1
  ), selected AS NOT MATERIALIZED (
    SELECT a.document_id FROM caller u JOIN vault.agent_documents a ON a.user_id=u.uid AND a.agent_id=u.aid
    UNION ALL
    SELECT l.document_id FROM caller u JOIN vault.agent_circles a ON a.user_id=u.uid AND a.agent_id=u.aid
    JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
  ), sample AS MATERIALIZED (
    -- A selected circle can contain the entire library. Inspect at most
    -- one extra link to choose a plan. Overlap can only favor the bulk
    -- plan earlier. Neither branch truncates the selection.
    SELECT document_id FROM selected LIMIT 129
  ), strategy AS MATERIALIZED (
    SELECT u.limited AND NOT EXISTS (SELECT FROM sample OFFSET 128) AS narrow
    FROM caller u
  )
  -- Drive both indexed grant lookups from the distinct selected IDs.
  -- A selection only restricts access. All current grants still compete
  -- for the strongest level, including grants from other active circles.
  SELECT s.document_id,max(p.level)
  FROM (SELECT DISTINCT document_id FROM sample) s
  CROSS JOIN LATERAL (
    SELECT g.level FROM grants g WHERE g.document_id=s.document_id OFFSET 0
  ) p
  WHERE (SELECT narrow FROM strategy)
  GROUP BY s.document_id
  UNION ALL
  SELECT p.document_id,max(p.level) FROM grants p CROSS JOIN caller u
  WHERE NOT (SELECT narrow FROM strategy)
    AND (NOT u.limited OR p.document_id IN (SELECT document_id FROM selected))
  GROUP BY p.document_id
$$;
