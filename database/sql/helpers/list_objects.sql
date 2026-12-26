-- Describe the database: one row for each table, column, rule, grant and so on, and the stored rows.
-- Run it as an administrator, because row security also hides rows from the owner.
-- Two databases with the same rows work the same. The order of columns does not count.
WITH ns AS (
  SELECT
    oid,
    nspname
  FROM pg_namespace
  WHERE nspname NOT IN ('public', 'information_schema') AND nspname !~ '^pg_'
),

rel AS (
  SELECT
    c.*,
    format('%s.%s', n.nspname, c.relname) AS name
  FROM pg_class c JOIN ns n ON n.oid = c.relnamespace
),

acl AS (
  SELECT
    'schema ' || nspname AS item,
    a.*
  FROM ns JOIN pg_namespace USING (oid, nspname),
    aclexplode(coalesce(nspacl, acldefault('n', nspowner))) a
  UNION ALL
  SELECT
    CASE relkind WHEN 'S' THEN 'sequence ' WHEN 'v' THEN 'view ' ELSE 'table ' END || name,
    a.*
  FROM rel,
    aclexplode(coalesce(relacl, acldefault(CASE relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", relowner))) a
  WHERE relkind IN ('r', 'v', 'S')
  UNION ALL
  SELECT
    format('column %s.%s', name, attname),
    a.*
  FROM rel
  JOIN pg_attribute ON attrelid = rel.oid, aclexplode(attacl) a
  UNION ALL
  SELECT
    'function ' || p.oid::regprocedure,
    a.*
  FROM pg_proc p JOIN ns ON ns.oid = p.pronamespace,
    aclexplode(coalesce(proacl, acldefault('f', proowner))) a
),

-- Nothing of ours belongs in public. Extensions and the list of applied migrations do.
in_public AS (
  SELECT
    'pg_class'::regclass AS catalog,
    oid
  FROM pg_class
  WHERE relnamespace = 'public'::regnamespace AND relname !~ '^_sqlx_migrations'
  UNION ALL
  SELECT
    'pg_proc'::regclass,
    oid
  FROM pg_proc
  WHERE pronamespace = 'public'::regnamespace
),

described AS (
  SELECT
    'in public: ' || pg_describe_object(catalog, oid, 0) AS item,
    NULL AS definition
  FROM in_public
  WHERE
    NOT EXISTS (
      SELECT 1 FROM pg_depend d
      WHERE d.classid = in_public.catalog AND d.objid = in_public.oid AND d.deptype = 'e'
    )
  UNION ALL
  -- The signing key is random.
  SELECT
    'rows of ' || name,
    query_to_xml(format('SELECT to_jsonb(t) FROM %s t', oid::regclass), FALSE, TRUE, '')::text
  FROM rel
  WHERE relkind = 'r' AND name <> 'mcp.approval_binding_key'
  UNION ALL
  SELECT
    format('%s %s.%s', CASE typtype WHEN 'e' THEN 'enum' ELSE 'type' END, nspname, typname),
    concat_ws(
      ' ', format_type(nullif(typbasetype, 0), typtypmod),
      (
        SELECT string_agg(pg_get_constraintdef(co.oid, TRUE), ' ' ORDER BY co.conname)
        FROM pg_constraint co
        WHERE co.contypid = t.oid
      )
    )
  FROM pg_type t JOIN ns ON ns.oid = t.typnamespace
  WHERE typtype NOT IN ('b', 'c')
  UNION ALL
  SELECT
    format('table %s', name),
    format(
      'persistence %s, row security %s, forced %s, options %s',
      relpersistence, relrowsecurity, relforcerowsecurity, reloptions
    )
  FROM rel
  WHERE relkind NOT IN ('v', 'i', 'S')
  UNION ALL
  SELECT
    format('column %s.%s', name, attname),
    concat_ws(
      ' ', format_type(atttypid, atttypmod),
      CASE WHEN attnotnull THEN 'NOT NULL' END, 'default ' || pg_get_expr(adbin, adrelid, TRUE),
      'generated ' || nullif(attgenerated::text, ''),
      'identity ' || nullif(attidentity::text, ''),
      'collation ' || collname
    )
  FROM rel JOIN pg_attribute ON attrelid = rel.oid AND attnum > 0 AND NOT attisdropped
  LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
  LEFT JOIN pg_collation co ON co.oid = attcollation
  WHERE relkind = 'r'
  UNION ALL
  -- PostgreSQL also stores NOT NULL as a constraint. The columns above show it.
  SELECT
    format('constraint %s on %s', conname, name),
    pg_get_constraintdef(co.oid, TRUE)
  FROM pg_constraint co JOIN rel ON rel.oid = conrelid
  WHERE contype NOT IN ('n', 't')
  UNION ALL
  SELECT
    'index ' || name,
    pg_get_indexdef(oid, 0, TRUE)
  FROM rel
  WHERE relkind = 'i'
  UNION ALL
  SELECT
    'view ' || name,
    format('options %s, %s', reloptions, pg_get_viewdef(oid, TRUE))
  FROM rel
  WHERE relkind = 'v'
  UNION ALL
  SELECT
    format('policy %s on %s', polname, name),
    format(
      'permissive %s, command %s, roles %s, using %s, check %s',
      polpermissive,
      polcmd,
      polroles::regrole[],
      pg_get_expr(polqual, polrelid, TRUE),
      pg_get_expr(polwithcheck, polrelid, TRUE)
    )
  FROM pg_policy JOIN rel ON rel.oid = polrelid
  UNION ALL
  SELECT
    format('trigger %s on %s', tgname, name),
    format('enabled %s, %s', tgenabled, pg_get_triggerdef(t.oid, TRUE))
  FROM pg_trigger t JOIN rel ON rel.oid = tgrelid
  WHERE NOT tgisinternal
  UNION ALL
  SELECT
    'function ' || p.oid::regprocedure,
    pg_get_functiondef(p.oid)
  FROM pg_proc p JOIN ns ON ns.oid = p.pronamespace
  UNION ALL
  SELECT
    'comment on ' || pg_describe_object(classoid, objoid, objsubid),
    description
  FROM pg_description
  WHERE
    objoid IN (
      SELECT oid FROM rel
      UNION ALL
      SELECT p.oid FROM pg_proc p JOIN ns ON ns.oid = p.pronamespace
    )
  UNION ALL
  SELECT
    'grants on ' || item,
    string_agg(
      format('%s to %s', privilege_type, coalesce(nullif(grantee, 0)::regrole::text, 'PUBLIC')),
      ', ' ORDER BY privilege_type, grantee::regrole::text
    )
  FROM acl
  GROUP BY item
)

SELECT
  item,
  coalesce(definition, '') AS definition
FROM described
ORDER BY item, definition
