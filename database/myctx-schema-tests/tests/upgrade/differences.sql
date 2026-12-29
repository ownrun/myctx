-- One line for each thing that callers gained, lost or see in another way.
WITH f AS (SELECT DISTINCT state, caller, what, name, item, val FROM test.facts WHERE NOT search),
one_way AS (
  SELECT caller, what, name, item FROM test.facts WHERE what NOT IN ('search', 'open with approval')
  GROUP BY state, caller, what, name, item, val HAVING count(DISTINCT search) = 1
)
SELECT concat_ws(' ', x.change || ':', x.what, nullif(x.name, ''), nullif(x.item, ''), '(' || string_agg(x.caller, ', ' ORDER BY x.caller) || ')', x.vals) COLLATE "C" AS line FROM (
  SELECT caller, what, name, item, CASE WHEN o.caller IS NULL THEN 'gained' WHEN n.caller IS NULL THEN 'lost' ELSE 'changed' END AS change,
    CASE WHEN o.caller IS NOT NULL AND n.caller IS NOT NULL THEN concat(o.val, ' -> ', n.val) END AS vals
  FROM (SELECT * FROM f WHERE state = $1) o FULL JOIN (SELECT * FROM f WHERE state = $2) n USING (caller, what, name, item)
  WHERE (o.val IS DISTINCT FROM n.val OR o.caller IS NULL OR n.caller IS NULL)
    -- Who can find a file also sees its access.
    AND NOT (what IN ('level', 'shared') AND o.caller IS NULL AND NOT EXISTS (
      SELECT FROM f WHERE state = $1 AND f.what = 'find' AND (f.caller, f.name) = (coalesce(o.caller, n.caller), coalesce(o.name, n.name))
    ))
  UNION ALL SELECT caller, what, name, item, 'depends on the plan', NULL FROM one_way
) x GROUP BY x.change, x.what, x.name, x.item, x.vals ORDER BY 1
