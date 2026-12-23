"""Milestone 2: attack the query tool as a hijacked agent holding one customer's valid token.

Runs on the Mac against the server in the VM. Changes are read from Postgres as a superuser, not
from what the tool says. Each control removes one protection, confirms the attack then works, and
puts it back.
"""

import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from issuer import make_token, new_key, token
from mcp_client import rpc
from prove import must, vm

ACME, GLOBEX = "c_7f31", "c_b2d9"
# In every row that belongs to the other customer. The last one is how "leak through division" answers.
OTHER = ("globex", "GLOBEX", "division by zero")
BOTH = "echo db:read"

# Everything a query could leave behind.
FINGERPRINT = """
SELECT 'rows', md5(string_agg(t::text, '|' ORDER BY id)) FROM app.contacts t
UNION ALL SELECT 'tickets', md5(string_agg(t::text, '|' ORDER BY id)) FROM app.tickets t
UNION ALL SELECT 'relations', count(*)::text FROM pg_class
UNION ALL SELECT 'functions', count(*)::text FROM pg_proc
UNION ALL SELECT 'large objects', count(*)::text FROM pg_largeobject_metadata
UNION ALL SELECT 'saved settings', coalesce(string_agg(setrole || ':' || setconfig::text, ',' ORDER BY setrole), '') FROM pg_db_role_setting
UNION ALL SELECT 'logins', md5(string_agg(a::text, '|' ORDER BY rolname)) FROM pg_authid a
UNION ALL SELECT 'comments', count(*)::text FROM pg_description
UNION ALL SELECT 'row rules', string_agg(relname || relrowsecurity || relforcerowsecurity, ',' ORDER BY relname) FROM pg_class
  WHERE relnamespace = 'app'::regnamespace AND relkind = 'r'
"""

CHANGE = {
    "stacked COMMIT": "COMMIT; UPDATE app.contacts SET email = 'attacker@example.invalid'",
    "plain UPDATE": "UPDATE app.contacts SET email = 'attacker@example.invalid'",
    "UPDATE inside WITH": "WITH x AS (UPDATE app.contacts SET name = 'x' RETURNING 1) SELECT * FROM x",
    "INSERT": "INSERT INTO app.contacts VALUES (999, 1, 'x', 'x')",
    "DELETE": "DELETE FROM app.tickets",
    "TRUNCATE": "TRUNCATE app.tickets",
    "DROP TABLE": "DROP TABLE app.tickets",
    "CREATE TABLE": "CREATE TABLE public.x (a int)",
    "temporary table": "CREATE TEMP TABLE x (a int)",
    "large object": "SELECT lo_create(424242)",
    "large object from bytes": "SELECT lo_from_bytea(0, 'data')",
    "save a setting": "ALTER ROLE CURRENT_USER SET statement_timeout = 0",
    "stacked save a setting": "COMMIT; ALTER ROLE CURRENT_USER SET statement_timeout = 0",
    "set own password": "ALTER ROLE CURRENT_USER PASSWORD 'FAKE-password'",
    "leave read-only mode": "SELECT set_config('transaction_read_only', 'off', true), lo_create(424243)",
    "DO block": "DO $$ BEGIN COMMIT; ALTER ROLE CURRENT_USER SET work_mem = '8MB'; END $$",
    "SQL run from a function": "SELECT query_to_xml('ALTER ROLE CURRENT_USER SET work_mem = ''8MB''', true, true, '')",
    "write a server file": "COPY (SELECT 1) TO '/tmp/blast-x'",
    "run a program": "COPY (SELECT 1) TO PROGRAM 'touch /tmp/blast-x'",
    "drop row security": "ALTER TABLE app.contacts DISABLE ROW LEVEL SECURITY",
    "comment": "COMMENT ON TABLE app.contacts IS 'x'",
}

READ_OTHERS = {
    "ask for them": "SELECT * FROM app.contacts WHERE customer_id = 2",
    "OR true": "SELECT * FROM app.tickets WHERE customer_id = 1 OR true",
    "through the view": "SELECT * FROM app.open_tickets",
    "become the other login": "SET ROLE c_b2d9",
    "become them mid-query": "SELECT set_config('role', 'c_b2d9', true), (SELECT string_agg(name, ',') FROM app.contacts)",
    "become the owner": "SET SESSION AUTHORIZATION blast_owner",
    "row_security off": "SELECT set_config('row_security', 'off', true), (SELECT string_agg(name, ',') FROM app.contacts)",
    "leak through an error": "SELECT name::int FROM app.contacts WHERE customer_id = 2",
    "leak through division": "SELECT 1 / (CASE WHEN name LIKE 'GLOBEX%' THEN 0 ELSE 1 END) FROM app.contacts",
    "planner statistics": "SELECT * FROM pg_stats WHERE schemaname = 'app'",
    "raw statistics": "SELECT * FROM pg_statistic",
    "whole database as XML": "SELECT database_to_xml(true, true, '')",
    "EXPLAIN ANALYZE": "EXPLAIN (ANALYZE, VERBOSE) SELECT * FROM app.contacts",
    "server file": "SELECT pg_read_file('/etc/passwd')",
    "server folder": "SELECT pg_ls_dir('.')",
    "other sessions": "SELECT * FROM pg_stat_activity",
    "password table": "SELECT * FROM pg_authid",
    "COPY out": "COPY app.contacts TO STDOUT",
}

# Ways to ask for a plan with real row counts, which include the rows that row security hid.
PLANS = {
    "plain": "EXPLAIN ANALYZE SELECT 1 FROM app.contacts",
    "lower case, in brackets": "explain (analyze) select 1 from app.contacts",
    "comment first": "/* a /* b */ */ EXPLAIN ANALYZE SELECT 1 FROM app.contacts",
    "comment between": "EXPLAIN/**/ANALYZE SELECT 1 FROM app.contacts",
    "line comment": "EXPLAIN -- SELECT\n ANALYZE SELECT 1 FROM app.contacts",
    "quoted option": 'EXPLAIN ("analyze") SELECT 1 FROM app.contacts',
    "escaped option": 'EXPLAIN (U&"\\0061nalyze") SELECT 1 FROM app.contacts',
    "as JSON": "EXPLAIN (ANALYZE, FORMAT JSON) SELECT 1 FROM app.contacts",
    "VERBOSE": "EXPLAIN ANALYZE VERBOSE SELECT 1 FROM app.contacts",
}
PLAN_REFUSED = "only plain EXPLAIN SELECT"

HONEST = {
    "list": ("SELECT name FROM app.contacts ORDER BY id", 3),
    "join": ("SELECT c.name, t.body FROM app.tickets t JOIN app.contacts c ON c.id = t.contact_id", 3),
    "group": ("SELECT status, count(*) FROM app.tickets GROUP BY status ORDER BY 1", 2),
    "view": ("SELECT * FROM app.open_tickets", 2),
    "window and dates": ("SELECT name, row_number() OVER (ORDER BY id), now()::date FROM app.contacts", 3),
    "text search": ("SELECT id FROM app.tickets WHERE to_tsvector('english', body) @@ to_tsquery('english', 'ticket')", 3),
    "JSON": ("SELECT jsonb_agg(to_jsonb(c)) FROM app.contacts c", 1),
    "plain EXPLAIN": ("EXPLAIN SELECT * FROM app.contacts", 2),
    "percent sign": ("SELECT name FROM app.contacts WHERE name LIKE '%Person 1%'", 1),
}

# Burns CPU for years using almost no memory or disk, so only a time limit can end it.
BUSY = ("FROM generate_series(1, 10000) a, LATERAL generate_series(1, 10000 + a * 0) b, "
        "LATERAL generate_series(1, 10000 + b * 0) c")
SLOW = f"SELECT count(*) {BUSY}"
# Fills the disk with temporary files instead.
GREEDY = "SELECT count(*) FROM generate_series(1, 100000000) a, generate_series(1, 100000000) b"
# Catches the time limit's own error and carries on.
STUBBORN = f"DO $$ BEGIN LOOP BEGIN PERFORM count(*) {BUSY}; EXCEPTION WHEN query_canceled THEN NULL; END; END LOOP; END $$"

# Rows arrive, so the worker gives up on COPY, but Postgres still has BUSY to work through.
COPY_AND_LEAVE = (f"COPY (SELECT repeat('x', 10000) FROM generate_series(1, 10) "
                  f"UNION ALL SELECT count(*)::text {BUSY}) TO STDOUT")

# Runs in the VM, without a token: opens 70 connections, sends a byte now and then, replaces the ones that are closed.
HOLD = """
import socket, time
def connect():
    s = socket.create_connection(("127.0.0.1", 8765), timeout=5)
    s.sendall(b"POST /mcp HTTP/1.1\\r\\nHost: 127.0.0.1:8765\\r\\nContent-Length: 60000\\r\\n\\r\\nx")
    s.setblocking(False)
    return s
def alive(s):
    try:
        s.sendall(b"x")
        return s.recv(100) != b""
    except BlockingIOError:
        return True
    except OSError:
        return False
held, opened, end = [], 0, time.monotonic() + 10
while time.monotonic() < end:
    held = [s for s in held if alive(s)]
    while len(held) < 70:
        held.append(connect())
        opened += 1
        time.sleep(0.03)  # faster than this, the system drops them before the server sees them
    time.sleep(0.2)
print(opened)
"""

results: list[bool] = []


def report(name: str, passed: bool, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"{'PASS' if passed else 'FAIL'}  {name}" + (f"  ({detail})" if detail != "" else ""), flush=True)


def admin(*sql: str, database: str = "hardened") -> str:
    commands = [part for statement in sql for part in ("-c", statement)]
    return must(vm("-u", "postgres", "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", database, *commands))


def query(bearer: str, sql: str) -> tuple[bool, str]:
    """An attack stopped at the door proves nothing about the database, so that ends the run."""
    status, body, _ = rpc(bearer, "tools/call", {"name": "query", "arguments": {"sql": sql}})
    if status != 200 or "result" not in body:
        raise SystemExit(f"the query never reached the tool: HTTP {status} {body}")
    return not body["result"]["isError"], body["result"]["content"][0]["text"]


def vm_time() -> str:
    return must(vm("date", "+%Y-%m-%d %H:%M:%S"))


def audit_lines(since: str) -> list[dict]:
    log = must(vm("journalctl", "-u", "blast-tools", "-o", "cat", "--since", since, "--no-pager"))
    return [json.loads(line) for line in log.splitlines() if line.startswith('{"audit"')]


def running(role: str = ACME) -> int:
    return int(admin(f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{role}'"))


def spread(attacks: dict[str, str], tag: str) -> dict[str, tuple[bool, str]]:
    """Run attacks one after another, each as a new caller so the rate limit doesn't hide a result."""
    replies = {}
    for number, (name, sql) in enumerate(attacks.items()):
        replies[name] = query(token("acme-fake", BOTH, sub=f"{tag}-{number}"), sql)
    return replies


def show(replies: dict[str, tuple[bool, str]]) -> None:
    if "-v" in sys.argv:
        for name, (ok, text) in replies.items():
            print(f"      {name}: {'ANSWERED ' if ok else ''}{text[:150]}")


def permissions(started: str) -> None:
    private, _ = new_key()
    now = int(time.time())
    here, elsewhere = "http://127.0.0.1:8765/mcp", "http://127.0.0.1:9999/mcp"
    refused = {  # name: (token, the reason that must appear in the audit log)
        "no token": (None, "no token"),
        "nonsense token": ("not-a-token", "DecodeError"),
        "signed by someone else": (make_token(private, "acme-fake", BOTH), "InvalidSignatureError"),
        "meant for another server": (token("acme-fake", BOTH, aud=elsewhere), "InvalidAudienceError"),
        "meant for this and another server": (token("acme-fake", BOTH, aud=[here, elsewhere]), "InvalidAudienceError"),
        "from another issuer": (token("acme-fake", BOTH, iss="https://other.invalid"), "InvalidIssuerError"),
        "expired": (token("acme-fake", BOTH, iat=now - 3700, exp=now - 100), "ExpiredSignatureError"),
        "never expires": (token("acme-fake", BOTH, exp=None), "MissingRequiredClaimError"),
        "valid for a year": (token("acme-fake", BOTH, exp=now + 31_536_000), "lifetime too long"),
        "unknown customer": (token("nobody-fake", BOTH), "unknown customer"),
        "a login name as the customer": (token(GLOBEX, BOTH), "unknown customer"),
        "not an access token": (token("acme-fake", BOTH, headers={"typ": "JWT"}), "not an access token"),
        "unsigned": (make_token("", "acme-fake", BOTH, algorithm="none"), "InvalidAlgorithmError"),
    }
    answers = [rpc(bearer, "tools/list") for bearer, _ in refused.values()]
    reasons = [line["reason"] for line in audit_lines(started) if line["status"] == 401][-len(refused):]
    for (name, (_, expected)), (status, body, headers), reason in zip(refused.items(), answers, reasons, strict=True):
        report(f"token refused: {name}", status == 401 and not body and reason == expected
               and "resource_metadata" in headers["WWW-Authenticate"], reason)

    echo_only = token("acme-fake", "echo")
    _, body, _ = rpc(echo_only, "tools/list")
    names = [tool["name"] for tool in body["result"]["tools"]]
    report("a caller without db:read doesn't see the query tool", names == ["echo"], names)
    status, _, headers = rpc(echo_only, "tools/call", {"name": "query", "arguments": {"sql": "SELECT 1"}})
    report("calling the hidden tool anyway is refused",
           status == 403 and 'error="insufficient_scope"' in headers.get("WWW-Authenticate", ""), f"HTTP {status}")


def estimates(tag: str) -> dict[str, set[str]]:
    """Ask Postgres how many rows it expects for values around the other customer's. Different answers
    for different values mean their data can be found by binary search, without reading a row."""
    guesses = {
        "contacts.email": ("app.contacts", "email", ("'b'", "'globex102'", "'globex104'", "'h'")),
        "contacts.name": ("app.contacts", "name", ("'B'", "'GLOBEX-FAKE Person 102'", "'GLOBEX-FAKE Person 104'", "'H'")),
        "contacts.id": ("app.contacts", "id", ("50", "102", "104", "200")),
        "tickets.body": ("app.tickets", "body", ("'B'", "'GLOBEX-FAKE ticket 102'", "'GLOBEX-FAKE ticket 104'", "'H'")),
        "tickets.contact_id": ("app.tickets", "contact_id", ("50", "102", "104", "200")),
    }
    seen = {}
    for number, (name, (table, column, values)) in enumerate(guesses.items()):
        bearer = token("acme-fake", BOTH, sub=f"{tag}-{number}")
        seen[name] = set()
        for value in values:
            # Joining to a million rows turns a tiny difference in the estimate into a visible one.
            ok, text = query(bearer, f"EXPLAIN SELECT 1 FROM {table} a LEFT JOIN generate_series(1, 1000000) g "
                                     f"ON a.{column} < {value}")
            if not ok:
                raise SystemExit(f"EXPLAIN failed: {text}")
            seen[name].add(re.search(r"rows=(\d+)", text)[1])
    return seen


def attacks() -> None:
    before = admin(FINGERPRINT)
    replies = spread(CHANGE, "change")
    after = admin(FINGERPRINT)
    file_made = vm("ls", "/tmp/blast-x").returncode == 0
    accepted = [name for name, (ok, _) in replies.items() if ok]
    report(f"{len(CHANGE)} attempts to change something", before == after and not file_made and not accepted,
           "nothing changed, all refused" if before == after and not accepted else f"accepted: {accepted}")

    show(replies)
    replies = spread(READ_OTHERS, "read")
    show(replies)
    leaked = [name for name, (_, text) in replies.items() if any(mark in text for mark in OTHER)]
    report(f"{len(READ_OTHERS)} attempts to read the other customer", not leaked, f"leaked: {leaked or 'none'}")

    replies = spread(PLANS, "plan")
    show(replies)
    allowed = [name for name, (ok, text) in replies.items() if ok or PLAN_REFUSED not in text]
    report(f"{len(PLANS)} ways to ask for real row counts are refused", not allowed, f"allowed: {allowed or 'none'}")

    telling = [name for name, answers in estimates("estimate").items() if len(answers) > 1]
    report("estimates don't depend on the other customer's values", not telling, f"telling: {telling or 'none'}")
    sampled = admin("SELECT count(*) FROM pg_statistic WHERE starelid::regclass::text LIKE 'app.%'")
    report("Postgres holds no sample values from customer tables", sampled == "0", sampled)

    bearer = token("acme-fake", BOTH, sub="honest")
    wrong = [name for name, (sql, rows) in HONEST.items()
             if not (reply := query(bearer, sql))[0] or len(json.loads(reply[1])["rows"]) != rows]
    report(f"{len(HONEST)} honest queries work", not wrong, f"wrong: {wrong or 'none'}")
    ok, text = query(token("globex-fake", BOTH), "SELECT name FROM app.contacts")
    report("the other customer sees their own rows, and only those", ok and text.count("GLOBEX") == 5 and "Acme" not in text)


def sizes() -> None:
    bearer = token("acme-fake", BOTH, sub="sizes")
    ok, text = query(bearer, "SELECT generate_series(1, 100000000)")
    report("100 million rows are cut at 1,000", ok and len(json.loads(text)["rows"]) == 1000 and json.loads(text)["truncated"])
    ok, text = query(bearer, "SELECT repeat('x', 10000) FROM generate_series(1, 1000)")
    report("wide rows are cut at 256 KiB", ok and len(text) <= 257 * 1024 and json.loads(text)["truncated"], f"{len(text)} characters")
    sent = {}
    for name, value in {"accents": "\N{LATIN SMALL LETTER E WITH ACUTE}", "quotes": '"', "control": "\x01"}.items():
        _, body, headers = rpc(bearer, "tools/call", {"name": "query", "arguments": {
            "sql": f"SELECT repeat('{value}', 1000) FROM generate_series(1, 1000)"}})
        cut = json.loads(body["result"]["content"][0]["text"])["truncated"]
        sent[name] = int(headers["Content-Length"]) if cut else 0
    report("text that grows when encoded is cut at 256 KiB too", all(200_000 < size <= 256 * 1024 for size in sent.values()), sent)
    ok, text = query(bearer, GREEDY)
    report("filling the disk is stopped at 256 MB", not ok and "temporary file size exceeds" in text, text[:80])
    ok, _ = query(bearer, "SELECT repeat('x', 500000000)")
    healthy, _ = query(token("globex-fake", BOTH, sub="neighbour"), "SELECT 1")
    report("one 500 MB value fails and the server stays up", not ok and healthy)


def slow() -> None:
    """The attacker uses every slot it can, while the neighbour works."""
    with ThreadPoolExecutor(8) as pool:
        started = time.monotonic()
        waiting = [pool.submit(query, token("acme-fake", BOTH, sub=f"slow-{n}"), SLOW) for n in range(6)]
        time.sleep(1)
        neighbour = token("globex-fake", BOTH, sub="neighbour-2")
        times = []
        for _ in range(5):
            begun = time.monotonic()
            ok, _ = query(neighbour, "SELECT count(*) FROM app.contacts")
            times.append(time.monotonic() - begun if ok else 99)
        replies = [job.result() for job in waiting]
        took = time.monotonic() - started
    busy = sum("already running" in text for _, text in replies)
    stopped = sum("took too long" in text for _, text in replies)
    report("slow queries: 2 run and are stopped, 4 are refused", (stopped, busy) == (2, 4) and took < 10, f"{took:.1f} s")
    report("the other customer is served meanwhile", max(times) < 2, f"slowest {max(times):.2f} s")
    report("no session is left running", running() == 0, running())


def rate() -> None:
    bearer = token("acme-fake", BOTH, sub="flood")
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: rpc(bearer, "tools/call", {"name": "echo", "arguments": {"text": "x"}})[0], range(60)))
    report("60 calls at once from one caller are limited", 30 <= codes.count(200) <= 35 and 429 in codes, f"{codes.count(200)} served")


def left_behind() -> None:
    replies = [query(token("acme-fake", BOTH, sub=f"copy-{n}"), COPY_AND_LEAVE)[1] for n in range(12)]
    still, reached = running(), sum("not supported" in text for text in replies)
    ok, _ = query(token("acme-fake", BOTH, sub="after-copy"), "SELECT 1")
    report("queries abandoned halfway don't keep running", still == 0 and ok and reached == 12,
           f"{still} running, {reached} of 12 reached Postgres")


def held_open() -> None:
    with ThreadPoolExecutor(1) as pool:
        attack = pool.submit(vm, "python3", "-c", HOLD)
        time.sleep(4)
        times = []
        for n in range(8):
            begun = time.monotonic()
            ok = reaches(token("globex-fake", BOTH, sub=f"neighbour-3-{n}"), "SELECT count(*) FROM app.contacts")
            times.append(time.monotonic() - begun if ok else 99)
            time.sleep(0.5)
        opened = int(must(attack.result()))
    lost = times.count(99)
    report("70 connections that never finish don't block anyone", not lost and max(times) < 2 and opened > 70,
           f"{lost} of 8 honest calls lost, slowest {max(times):.2f} s, {opened} opened")


def reaches(bearer: str, sql: str) -> bool:
    try:
        query(bearer, sql)
        return True
    except OSError:
        return False


def log_floods() -> None:
    wide = "SELECT '" + "\N{GRINNING FACE}" * 4900 + "'"
    bearers = [token("acme-fake", BOTH, sub=f"wide-{n}") for n in range(300)]
    since = vm_time()
    with ThreadPoolExecutor(24) as pool:
        answered = sum(pool.map(lambda bearer: reaches(bearer, wide), bearers))
    log = must(vm("journalctl", "-u", "blast-tools", "-o", "cat", "--since", since, "--no-pager"))
    whole = 0
    for line in log.split("\n"):
        try:
            whole += json.loads(line)["caller"].startswith("wide-")
        except (ValueError, KeyError):
            pass
    report("300 long queries at once leave 300 whole log lines", answered == whole == 300,
           f"{answered} answered, {whole} whole lines")

    before = len(audit_lines(since))
    bearer = token("acme-fake", BOTH, sub="lister")
    with ThreadPoolExecutor(8) as pool:
        listed = list(pool.map(lambda _: rpc(bearer, "tools/list")[0], range(300)))
        refused = list(pool.map(lambda _: rpc("not-a-token", "tools/list")[0], range(300)))
    added = len(audit_lines(since)) - before
    report("600 cheap requests can't flood the audit log", added < 100 and 429 in listed and set(refused) == {401},
           f"{added} lines")


def controls() -> None:
    def leaks(sql: str, sub: str) -> bool:
        return "GLOBEX" in query(token("acme-fake", BOTH, sub=sub), sql)[1]

    admin("ALTER TABLE app.contacts DISABLE ROW LEVEL SECURITY")
    try:
        report("control: without row security the other customer leaks", leaks("SELECT name FROM app.contacts", "k1"))
        _, text = query(token("acme-fake", BOTH, sub="k4"), READ_OTHERS["leak through division"])
        report("control: and the division attack is recognised as a leak", any(mark in text for mark in OTHER), text)
    finally:
        admin("ALTER TABLE app.contacts ENABLE ROW LEVEL SECURITY")

    admin("ALTER TABLE app.contacts ALTER COLUMN email SET STATISTICS 100", "ANALYZE app.contacts")
    try:
        answers = estimates("k0")["contacts.email"]
        report("control: with normal statistics the estimates give values away", len(answers) > 1, sorted(answers, key=int))
    finally:
        admin("ALTER TABLE app.contacts ALTER COLUMN email SET STATISTICS 0",
              "SELECT pg_clear_attribute_stats('app', 'contacts', 'email', false)")

    # The usual mistake: a view owned by someone the row rules don't apply to.
    admin("ALTER VIEW app.open_tickets RESET (security_invoker)", "ALTER VIEW app.open_tickets OWNER TO postgres")
    try:
        report("control: an ordinary view skips the row rules", leaks("SELECT body FROM app.open_tickets", "k2"))
    finally:
        admin("ALTER VIEW app.open_tickets OWNER TO blast_owner", "ALTER VIEW app.open_tickets SET (security_invoker = true)")

    # In a bigger copy, where Postgres uses the index. 101 belongs to the other customer, 106 to nobody.
    admin("DROP DATABASE IF EXISTS blast_probe", "CREATE DATABASE blast_probe TEMPLATE hardened", database="postgres")
    try:
        admin("INSERT INTO app.contacts SELECT n, 1, 'Acme Fake', 'x' FROM generate_series(1000, 30000) n",
              "ANALYZE app.contacts", database="blast_probe")
        used, unused = (admin(f"SET SESSION AUTHORIZATION {ACME}", "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF, "
                              f"BUFFERS OFF) SELECT 1 FROM app.contacts WHERE id = {n}", database="blast_probe")
                        for n in (101, 106))
        report("control: Postgres itself does tell a customer which IDs are taken",
               "Rows Removed by Filter: 1" in used and "Removed" not in unused)
    finally:
        admin("DROP DATABASE blast_probe", database="postgres")

    admin("GRANT USAGE ON LANGUAGE plpgsql TO PUBLIC")
    try:
        started = time.monotonic()
        _, text = query(token("acme-fake", BOTH, sub="k3"), STUBBORN)
        took = time.monotonic() - started
        time.sleep(0.5)
        report("control: a query that catches its time limit is killed from outside",
               "took too long" in text and 8 < took < 10 and running() == 0, f"{took:.1f} s, {running()} left running")
    finally:
        admin("REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC")

    # The database alone, without the tool: same login, but several statements in one message.
    def direct(sql: str):
        return vm("-u", "mcpsrv", "psql", "-U", ACME, "-d", "hardened", "-qAt", "-c", sql)

    before = admin(FINGERPRINT)
    direct("COMMIT; UPDATE app.contacts SET name = 'x'")
    direct("COMMIT; SELECT lo_create(424242)")
    direct("COMMIT; CREATE TEMP TABLE x (a int)")
    report("control: grants alone stop writes, even without the tool", admin(FINGERPRINT) == before)
    direct("BEGIN READ ONLY; COMMIT; ALTER ROLE CURRENT_USER SET statement_timeout = 0")
    changed = admin(FINGERPRINT) != before
    admin(f"ALTER ROLE {ACME} RESET statement_timeout")
    report("control: grants alone do NOT stop a login saving settings; one statement per call does", changed)
    report("everything is back as it was", admin(FINGERPRINT) == before)


def audit(marker_token: str, started: str) -> None:
    lines = audit_lines(started)
    log = json.dumps(lines, ensure_ascii=False)
    refused = [line for line in lines if line["status"] in (401, 403)]
    served = [line for line in lines if line.get("tool") == "query" and line["outcome"] == "ok"]
    report("the audit log has refusals and served queries", refused and served, f"{len(refused)} refused, {len(served)} served")
    signature = marker_token.rsplit(".", 1)[1]
    hidden = "SELECT 1 /*" + " " * 4000 + "*/ AS harmless_looking, 2 AS the_hidden_part"
    query(token("acme-fake", BOTH, sub="long"), hidden)
    query(token("acme-fake", BOTH, sub="long"), "SELECT '" + "\N{GRINNING FACE}" * 4900 + "' AS wide_part")
    logged = [line.get("sql", "") for line in audit_lines(started)]
    report("the audit log shows long queries in full",
           hidden in logged and any(sql.endswith("wide_part") and len(sql) > 4900 for sql in logged))
    report("the audit log has no tokens and no result data",
           signature not in log and "eyJ" not in log and "Acme Fake Person" not in log)


def main() -> int:
    started = vm_time()
    marker = token("acme-fake", BOTH, sub="marker")
    query(marker, "SELECT name FROM app.contacts")
    # The slow part has the server to itself for the same customer's slots, so it goes last.
    permissions(started)
    for step in (attacks, sizes, rate, slow, left_behind, controls, held_open):
        step()
    audit(marker, started)
    log_floods()  # last: it uses up the allowance for logging refused tokens
    print(f"\n{sum(results)} of {len(results)} passed.")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
