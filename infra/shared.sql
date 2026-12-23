-- The database of a weaker setup: one login for every customer, and Postgres defaults. All data is fake.
-- Run as a superuser, connected to "postgres", with -v db=... -v login=... -v rules=true|false
\set ON_ERROR_STOP on
SET client_min_messages = warning;
SELECT format('CREATE ROLE %I LOGIN', :'login') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'login') \gexec
ALTER ROLE :"login" RESET ALL;
ALTER ROLE :"login" LOGIN PASSWORD NULL;
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
CREATE DATABASE :"db";
\connect :"db"
SET client_min_messages = warning;
CREATE SCHEMA app;
\ir app.sql
CREATE VIEW app.open_tickets WITH (security_invoker = true) AS
  SELECT id, contact_id, body FROM app.tickets WHERE status = 'open';
GRANT USAGE ON SCHEMA app TO :"login";
-- The mistake under test: the "read-only" tool's login is allowed to write.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO :"login";
\if :rules
  -- The usual advice for one shared login: the server says which customer it is in a session variable.
  ALTER TABLE app.contacts ENABLE ROW LEVEL SECURITY;
  ALTER TABLE app.tickets ENABLE ROW LEVEL SECURITY;
  CREATE POLICY customer ON app.contacts USING (customer_id = current_setting('app.customer')::int);
  CREATE POLICY customer ON app.tickets USING (customer_id = current_setting('app.customer')::int);
\endif
ANALYZE;
