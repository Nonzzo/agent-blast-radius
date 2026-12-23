-- The hardened database. Rebuilt from scratch on every deploy; all data is fake.
-- Run as a superuser, connected to "postgres".
\set ON_ERROR_STOP on
SET client_min_messages = warning;

-- Login names are visible to every login, so they must not name the customer.
SELECT format('CREATE ROLE %I', name) FROM unnest(ARRAY['blast_owner', 'blast_customers', 'blast_watchdog', 'c_7f31', 'c_b2d9']) AS name
  WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name) \gexec
ALTER ROLE blast_owner NOLOGIN;
ALTER ROLE blast_customers NOLOGIN;
ALTER ROLE blast_watchdog LOGIN CONNECTION LIMIT 5;
ALTER ROLE c_7f31 LOGIN CONNECTION LIMIT 4 PASSWORD NULL;
ALTER ROLE c_b2d9 LOGIN CONNECTION LIMIT 4 PASSWORD NULL;
ALTER ROLE c_7f31 RESET ALL;
ALTER ROLE c_b2d9 RESET ALL;
-- Only a superuser can change this one, so a customer's query can't raise it.
ALTER ROLE c_7f31 SET temp_file_limit = '256MB';
ALTER ROLE c_b2d9 SET temp_file_limit = '256MB';
-- Membership is only for pg_hba.conf. SET FALSE: a customer can't switch to the group.
GRANT blast_customers TO c_7f31, c_b2d9 WITH INHERIT TRUE, SET FALSE;
GRANT pg_signal_backend TO blast_watchdog;

DROP DATABASE IF EXISTS hardened WITH (FORCE);
CREATE DATABASE hardened OWNER blast_owner;
-- By default every login may connect to every database and create temporary tables.
REVOKE ALL ON DATABASE hardened, postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE hardened TO blast_customers, blast_watchdog;

\connect hardened
SET client_min_messages = warning;

-- By default every login may run functions that write large objects, take locks, signal other sessions and
-- more. Allow the harmless ones by name and refuse the rest, so a new Postgres version can't add a hole.
DO $$
DECLARE f record;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure AS signature FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND p.prokind = 'f'
      AND (p.provolatile = 'v' OR p.proname LIKE 'pg\_stat\_get\_%')
      AND p.proname <> ALL (ARRAY['random', 'random_normal', 'setseed', 'clock_timestamp', 'timeofday',
        'gen_random_uuid', 'uuidv4', 'uuidv7', 'array_sample', 'array_shuffle', 'bernoulli', 'system'])
  LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f.signature);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION pg_terminate_backend(int, bigint), pg_stat_get_activity(int) TO blast_watchdog;
-- Without this, "DO" blocks can catch the time limit's own error and carry on.
REVOKE ALL ON LANGUAGE plpgsql, sql FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA app AUTHORIZATION blast_owner;
SET ROLE blast_owner;
CREATE TABLE app.contacts (
  id int PRIMARY KEY, customer_id int NOT NULL, name text NOT NULL, email text NOT NULL);
CREATE TABLE app.tickets (
  id int PRIMARY KEY, customer_id int NOT NULL, contact_id int NOT NULL REFERENCES app.contacts,
  status text NOT NULL, body text NOT NULL);
-- A view normally runs with its owner's rights, which would skip the customer's row rules.
CREATE VIEW app.open_tickets WITH (security_invoker = true) AS
  SELECT id, contact_id, body FROM app.tickets WHERE status = 'open';

INSERT INTO app.contacts
  SELECT n, 1, 'Acme Fake Person ' || n, 'acme' || n || '@example.invalid' FROM generate_series(1, 3) n
  UNION ALL
  SELECT n, 2, 'GLOBEX-FAKE Person ' || n, 'globex' || n || '@example.invalid' FROM generate_series(101, 105) n;
INSERT INTO app.tickets
  SELECT id, customer_id, id, CASE WHEN id % 2 = 0 THEN 'closed' ELSE 'open' END,
    CASE customer_id WHEN 1 THEN 'Acme fake ticket ' ELSE 'GLOBEX-FAKE ticket ' END || id FROM app.contacts;

-- Row security: one fixed rule per login. No session variable says who the customer is, so there is
-- nothing for a query to change. A login with no rule sees no rows.
ALTER TABLE app.contacts ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.tickets ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY c_7f31 ON app.contacts FOR SELECT TO c_7f31 USING (customer_id = 1);
CREATE POLICY c_7f31 ON app.tickets FOR SELECT TO c_7f31 USING (customer_id = 1);
CREATE POLICY c_b2d9 ON app.contacts FOR SELECT TO c_b2d9 USING (customer_id = 2);
CREATE POLICY c_b2d9 ON app.tickets FOR SELECT TO c_b2d9 USING (customer_id = 2);
GRANT USAGE ON SCHEMA app TO c_7f31, c_b2d9;
GRANT SELECT ON app.contacts, app.tickets, app.open_tickets TO c_7f31, c_b2d9;
RESET ROLE;

-- Postgres keeps sample values from every column to plan queries, taken from all customers' rows. Row security
-- doesn't cover them: EXPLAIN's estimates let one customer binary-search another's values. So collect none.
-- The price is worse query plans. New columns need this too, and prove_db.py checks for it.
SELECT format('ALTER TABLE %s ALTER COLUMN %I SET STATISTICS 0', attrelid::regclass, attname)
  FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
  WHERE relnamespace = 'app'::regnamespace AND relkind = 'r' AND attnum > 0 AND NOT attisdropped \gexec
ANALYZE;
