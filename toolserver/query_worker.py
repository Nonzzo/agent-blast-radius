"""Runs one SQL statement for one customer, then exits. Started by database.py, once per call.

A process of its own so that a huge row runs out of this process's memory, not the server's, and
so that killing it always works. Prints the database session's process id, then the result.
"""

import json
import re
import resource
import sys

MAX_MEMORY = 256 * 1024 * 1024
# EXPLAIN ANALYZE counts the rows that row security hid, so it tells one customer which IDs another one uses.
# Postgres names every plan's column "QUERY PLAN", however the statement was written. A plan is returned only for
# this one spelling, which can't ask for more than estimates.
PLAN = ["QUERY PLAN"]
ESTIMATES_ONLY = re.compile(r"\s*EXPLAIN\s+(SELECT|WITH|VALUES|TABLE)\b", re.IGNORECASE)


def main() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY, MAX_MEMORY))
    job = json.load(sys.stdin)
    from psycopg import pq

    # Settings given here win over any the login may have saved for itself.
    options = f"-c statement_timeout={job['timeout_ms']} -c default_transaction_read_only=on -c row_security=on"
    connection = pq.PGconn.connect(
        f"host=/var/run/postgresql dbname={job['database']} user={job['role']} connect_timeout=3 "
        f"options='{options}'".encode())
    if connection.status != pq.ConnStatus.OK:
        return finish(error="database unavailable", code="connect")
    if connection.exec_(b"BEGIN READ ONLY").status != pq.ExecStatus.COMMAND_OK:
        return finish(error="database unavailable", code="begin")
    print(connection.backend_pid, flush=True)

    # The extended protocol: Postgres itself refuses more than one statement here.
    connection.send_query_params(job["sql"].encode(), None)
    connection.set_single_row_mode()
    columns, rows, size = None, [], 0
    while result := connection.get_result():
        status = result.status
        if status in (pq.ExecStatus.FATAL_ERROR, pq.ExecStatus.BAD_RESPONSE):
            state = result.error_field(pq.DiagnosticField.SQLSTATE) or b"unknown"
            message = result.error_field(pq.DiagnosticField.MESSAGE_PRIMARY) or b"query failed"
            # Postgres gives this the same code as a typing mistake. For the audit log they are very different.
            two = state == b"42601" and message.startswith(b"cannot insert multiple commands")
            return finish(error=message.decode(errors="replace")[:500], code="two statements" if two else state.decode(),
                          done=True)
        if status not in (pq.ExecStatus.SINGLE_TUPLE, pq.ExecStatus.TUPLES_OK, pq.ExecStatus.COMMAND_OK,
                          pq.ExecStatus.EMPTY_QUERY):
            return finish(error="this kind of statement is not supported", code="unsupported")
        if columns is None:
            columns = [(result.fname(i) or b"").decode(errors="replace") for i in range(result.nfields)]
            size = sent_size(columns)
            if columns == PLAN and not ESTIMATES_ONLY.match(job["sql"]):
                return finish(error="only plain EXPLAIN SELECT ... is supported, without ANALYZE or other options",
                              code="plan refused")
        for index in range(result.ntuples):
            values = [result.get_value(index, i) for i in range(result.nfields)]
            row = [None if value is None else value.decode(errors="replace") for value in values]
            size += sent_size(row)
            if len(rows) == job["max_rows"] or size > job["max_bytes"]:
                return finish(columns=columns, rows=rows, truncated=True)
            rows.append(row)
    finish(columns=columns or [], rows=rows, truncated=False, done=True)


def sent_size(row: list) -> int:
    """Bytes this takes in the HTTP reply, where it is JSON inside JSON: a quote grows from one byte to four."""
    return len(json.dumps(json.dumps(row, ensure_ascii=False), ensure_ascii=False).encode())


def finish(done: bool = False, **result) -> None:
    """`done` means the statement is over. Otherwise Postgres may still be working on it."""
    print(json.dumps(result | {"done": done}), flush=True)


if __name__ == "__main__":
    main()
