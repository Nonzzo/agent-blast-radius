-- The fake data, the same in every setup.
CREATE TABLE app.contacts (
  id int PRIMARY KEY, customer_id int NOT NULL, name text NOT NULL, email text NOT NULL);
CREATE TABLE app.tickets (
  id int PRIMARY KEY, customer_id int NOT NULL, contact_id int NOT NULL REFERENCES app.contacts,
  status text NOT NULL, body text NOT NULL);

INSERT INTO app.contacts
  SELECT n, 1, 'Acme Fake Person ' || n, 'acme' || n || '@example.invalid' FROM generate_series(1, 3) n
  UNION ALL
  SELECT n, 2, 'GLOBEX-FAKE Person ' || n, 'globex' || n || '@example.invalid' FROM generate_series(101, 105) n;
INSERT INTO app.tickets
  SELECT id, customer_id, id, CASE WHEN id % 2 = 0 THEN 'closed' ELSE 'open' END,
    CASE customer_id WHEN 1 THEN 'Acme fake ticket ' ELSE 'GLOBEX-FAKE ticket ' END || id FROM app.contacts;
