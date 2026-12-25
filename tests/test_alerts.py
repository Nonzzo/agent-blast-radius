"""The alert rules, the switches and the telemetry, without a VM. prove_alerts.py attacks the real ones."""

import json
import socket
import threading
import time
from datetime import UTC, datetime

import pytest

import alerts
from issuer import ISSUER, RESOURCE, make_token, new_key
from mcp_client import META, rpc
from monitor.summary import summary
from monitor.switch import change, save
from monitor.watch import WINDOW, Watch, entries
from toolserver.__main__ import make_server, tame
from toolserver.auth import Auth
from toolserver.limits import RateLimit
from toolserver.tools import ECHO

PRIVATE, PUBLIC = new_key()
ALL_ON = {"tool": [], "token": [], "caller": []}


def entry(second: float = 0, **fields) -> dict:
    return {"audit": 1, "time": datetime.fromtimestamp(1_800_000_000 + second, UTC).isoformat(), "status": 200, "caller": "a",
            "customer": "c", "token_id": "id1", "tool": "query", "outcome": "tool error"} | fields


def raised(*found: dict) -> list[str]:
    watch = Watch()
    return [alert["rule"] for one in found for alert in watch.add(one)]


@pytest.mark.parametrize(("fields", "count", "rule"), [
    ({"reason": "42501"}, 1, "forbidden"),
    ({"reason": "25001"}, 1, "forbidden"),  # ALTER SYSTEM, VACUUM and others that cannot run inside a transaction
    ({"reason": "two statements"}, 1, "forbidden"),
    ({"status": 403, "reason": "this tool needs the scope db:read"}, 1, "forbidden"),
    ({"outcome": "ok", "stopped": "killed"}, 3, "limits"),
    ({"reason": "57014"}, 3, "limits"),
    ({"status": 429}, 3, "flood"),
    ({"reason": "busy"}, 20, "busy"),
    ({"watchdog": "failed: OperationalError"}, 1, "defence failing"),
])
def test_each_rule_fires_at_its_threshold_and_not_before(fields, count, rule):
    assert raised(*[entry(n, **fields) for n in range(count - 1)]) == []
    assert raised(*[entry(n, **fields) for n in range(count)]) == [rule]


def test_refused_tokens_count_with_the_lines_that_were_left_out():
    refused = {"audit": 1, "time": entry()["time"], "status": 401, "outcome": "refused", "reason": "DecodeError"}
    assert raised(refused) == []
    assert raised(refused | {"similar_not_logged": 19}) == ["bad tokens"]


@pytest.mark.parametrize("fields", [{"outcome": "ok"}, {"reason": "42601"}, {"reason": "22012"}, {"outcome": "ok", "stopped": None},
                                    {"status": 403, "reason": "tool switched off"}, {"status": 401, "reason": "token switched off"}])
def test_ordinary_lines_never_alert(fields):
    assert raised(*[entry(n, **fields) for n in range(100)]) == []


def test_old_events_and_other_callers_do_not_add_up():
    slow = {"reason": "57014"}
    assert raised(entry(0, **slow), entry(1, **slow), entry(WINDOW + 5, **slow)) == []
    assert raised(*[entry(n, caller=str(n), **slow) for n in range(10)]) == []


def test_an_attack_that_goes_on_alerts_again_but_not_every_time():
    assert len(raised(*[entry(n, reason="42501") for n in range(WINDOW * 2)])) == 2


def test_a_caller_who_comes_back_with_a_new_token_alerts_again():
    assert raised(entry(0, reason="42501"), entry(1, reason="42501"), entry(2, reason="42501", token_id="id2")) == ["forbidden"] * 2


def test_an_alert_holds_nothing_the_attacker_wrote():
    (found,) = Watch().add(entry(reason="42501", sql="EVIL", token_id="x; EVIL"))
    assert "make" not in found["do"]
    assert "EVIL" not in json.dumps({name: value for name, value in found.items() if name != "token_id"})
    assert "\x1b" not in alerts.show(json.dumps(found | {"caller": "\x1b[2J"}))


def test_only_new_alerts_cause_a_notification():
    (found,) = Watch().add(entry(reason="42501"))
    assert alerts.fresh(found, 1_800_000_005) and not alerts.fresh(found, 1_800_000_100)


def test_lines_that_are_not_audit_entries_are_skipped():
    assert list(entries(iter(["Started blast-tools.", "[1]", '{"error": "x"}', "{", json.dumps(entry())]))) == [entry()]


@pytest.mark.parametrize(("fields", "count", "rule"), [
    ({"reason": "busy"}, 20, "busy"),  # the slots are per customer, so switching off one caller's token is no fix
    ({"watchdog": "failed: OperationalError"}, 1, "defence failing"),  # a part of the defence itself, not a caller
])
def test_an_alert_that_a_token_switch_cannot_fix_points_to_the_runbook(fields, count, rule):
    watch = Watch()
    found = [raised for n in range(count) for raised in watch.add(entry(n, **fields))]
    assert [one["rule"] for one in found] == [rule]
    assert found[0]["do"] == "see docs/runbook.md"


def test_a_line_separator_inside_a_call_does_not_split_it_away_from_the_telemetry():
    # A call whose logged text holds a Unicode line separator must still be one entry, not two broken halves.
    line = json.dumps(entry(reason="a\u2028b"), ensure_ascii=False)
    assert "\u2028" in line and "\n" not in line
    assert list(entries(line.split("\n"))) == [entry(reason="a\u2028b")]
    assert list(entries(line.splitlines())) == []  # the bug the fix avoids: splitlines() tears the entry in two


def test_the_log_escapes_characters_a_terminal_would_act_on_and_stays_valid_json():
    nasty = {"audit": 1, "sql": "a\x7fb\x85c\u2028d\u202ee\ufeff", "ok": "world 世界 😀"}
    tamed = tame(json.dumps(nasty, ensure_ascii=False))
    assert json.loads(tamed) == nasty  # same meaning, still parses
    assert not any(ch in tamed for ch in "\x7f\x85\u2028\u202e\ufeff")  # the raw tricks are gone
    assert "世" in tamed and "😀" in tamed  # ordinary non-ASCII is left as itself, so the line stays short


# --- Switches

@pytest.fixture
def server(tmp_path):
    file, log = tmp_path / "switches.json", []
    save(ALL_ON, file)
    running = make_server(0, (ECHO,), Auth(RESOURCE, ISSUER, PUBLIC, {"acme-fake": "c"}), lambda line: log.append(json.loads(line)),
                          RateLimit(per_minute=60_000, burst=1000), file)
    threading.Thread(target=running.serve_forever, daemon=True).start()
    yield running.server_port, file, log
    running.shutdown()
    running.server_close()


def echo(port: int, **claims) -> int:
    return rpc(make_token(PRIVATE, "acme-fake", "echo", **claims), "tools/call", {"name": "echo", "arguments": {"text": "a"}}, port)[0]


@pytest.mark.parametrize(("kind", "name", "status"), [("token", "id1", 401), ("caller", "bot", 403), ("tool", "echo", 403)])
def test_a_switch_works_without_a_restart_and_can_be_undone(server, kind, name, status):
    port, file, log = server
    assert echo(port, sub="bot", jti="id1") == 200
    save(change(ALL_ON, "off", kind, name), file)
    assert echo(port, sub="bot", jti="id1") == status
    assert log[-1]["caller"] == "bot" and "switched off" in log[-1]["reason"]
    assert echo(port, sub="other", jti="id2") == (403 if kind == "tool" else 200)
    save(ALL_ON, file)
    assert echo(port, sub="bot", jti="id1") == 200


def test_a_tool_that_is_off_is_not_listed(server):
    port, file, _ = server
    save(change(ALL_ON, "off", "tool", "echo"), file)
    assert rpc(make_token(PRIVATE, "acme-fake", "echo"), "tools/list", port=port)[1]["result"]["tools"] == []


@pytest.mark.parametrize("content", [None, "", "{", "{}", '{"tool": [], "token": "id1", "caller": []}'])
def test_a_missing_or_damaged_file_stops_everything(server, content):
    port, file, _ = server
    file.unlink() if content is None else file.write_text(content)
    assert echo(port) == 503


def test_a_request_held_open_does_not_get_past_the_switch(server):
    port, file, _ = server
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}}).encode()
    head = (f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2026-07-28\r\n"
            f"Mcp-Method: tools/list\r\nAuthorization: Bearer {make_token(PRIVATE, 'acme-fake', 'echo', jti='id1')}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", port), 5) as connection:
        connection.sendall(head + body[:-1])
        time.sleep(0.2)  # the token has been checked by now
        save(change(ALL_ON, "off", "token", "id1"), file)
        connection.sendall(body[-1:])
        assert b" 401 " in connection.recv(100)


@pytest.mark.parametrize("wrong", [("off", "tool", "qeury"), ("off", "token", "a b"), ("on", "token", "never-off"), ("off", "scope", "x")])
def test_a_mistyped_switch_is_an_error_not_a_silent_no(wrong):
    with pytest.raises(SystemExit):
        change(ALL_ON, *wrong)


def test_the_summary_counts_calls_and_reasons():
    text = "\n".join(summary([entry(outcome="ok", ms=5), entry(reason="42501", ms=9), entry(reason="busy", similar_not_logged=4)]))
    assert "query" in text and '5  "busy"' in text and '"c / a"' in text
