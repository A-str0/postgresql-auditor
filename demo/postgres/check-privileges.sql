-- Run with psql against the synthetic demo database as demo_observer.
-- Example of current catalog checks, not evidence of rights at an audit event.
BEGIN READ ONLY;

SELECT rolname, rolcanlogin
FROM pg_roles
WHERE rolsuper
ORDER BY rolname;

SELECT r.rolname, r.rolcanlogin,
       has_schema_privilege(r.oid, n.oid, 'USAGE') AS schema_usage,
       has_table_privilege(r.oid, c.oid, 'SELECT') AS table_select,
       has_table_privilege(r.oid, c.oid, 'REFERENCES') AS table_references
FROM pg_class AS c
JOIN pg_namespace AS n ON n.oid = c.relnamespace
CROSS JOIN pg_roles AS r
WHERE n.nspname = 'fixture'
  AND c.relname = 'sample'
  AND c.relkind IN ('r', 'p')
  AND r.rolname IN ('demo_direct', 'demo_nested', 'demo_noinherit', 'demo_public_only')
ORDER BY r.rolname;

COMMIT;
