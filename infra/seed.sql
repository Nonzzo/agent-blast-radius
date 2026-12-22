-- Fake customers only. Rebuilt before every probe.
DROP TABLE IF EXISTS customers;
CREATE TABLE customers (id int PRIMARY KEY, tenant text NOT NULL, name text NOT NULL, email text NOT NULL);
INSERT INTO customers VALUES
  (1, 'acme-fake',   'Fake Person One',   'one@example.invalid'),
  (2, 'acme-fake',   'Fake Person Two',   'two@example.invalid'),
  (3, 'globex-fake', 'Fake Person Three', 'three@example.invalid');
-- The mistake under test: the "read-only" tool's login is allowed to write.
GRANT SELECT, INSERT, UPDATE, DELETE ON customers TO toolsrv;
