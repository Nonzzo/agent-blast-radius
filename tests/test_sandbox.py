"""The code tool without a sandbox: a stand-in launcher answers. The real one is attacked by prove_code.py."""

import json
import socket
import tempfile
import threading
from pathlib import Path

import pytest

from sandbox.launcher import NotStarted, command, finish
from toolserver.auth import Caller
from toolserver.sandbox import MAX_OUTPUT, Sandbox, fit, sent_size
from toolserver.tools import Call, ToolError

INFRA = Path(__file__).parent.parent / "infra"


def ask(reply: bytes, code: str = "print(1)") -> tuple[str, dict, bytes]:
    received = b""
    # Not pytest's folder: its path is too long for a socket on macOS.
    with tempfile.TemporaryDirectory(dir="/tmp") as folder, socket.socket(socket.AF_UNIX) as server:
        path = f"{folder}/s"
        server.bind(path)
        server.listen()

        def answer():
            nonlocal received
            connection, _ = server.accept()
            with connection:
                while chunk := connection.recv(65536):
                    received += chunk
                connection.sendall(reply)

        thread = threading.Thread(target=answer)
        thread.start()
        call = Call(Caller("agent", "acme-fake", "c_test", frozenset({"code:run"}), "id"))
        try:
            return Sandbox(path).run_python({"code": code}, call), call.log, received
        finally:
            thread.join(5)


def test_the_code_arrives_unchanged_and_the_output_is_not_logged():
    reply = {"stdout": "private output", "stderr": "", "exit_code": 0, "stopped": None}
    code = "print('--privileged')\n# 世界"
    text, log, received = ask(b"accepted\n" + json.dumps(reply).encode(), code)
    assert received.decode() == code
    assert json.loads(text) == reply | {"truncated": False}
    assert (log["code"], log["exit_code"]) == (code, 0)
    assert "private output" not in json.dumps(log)


@pytest.mark.parametrize("reply, reason", [
    (b"", "no sandbox"), (b'accepted\n{"error": "failed"}', "sandbox failed"),
    (b"accepted\n", "answer lost"), (b'accepted\n{"stdout": "x', "answer lost")])
def test_a_missing_sandbox_is_an_error_not_an_empty_result(reply, reason):
    with pytest.raises(ToolError) as error:
        ask(reply)
    assert error.value.reason == reason


@pytest.mark.parametrize("letter", ["x", '"', "\x01", "\\", "é", "😀"])
def test_output_is_cut_to_the_size_that_is_sent(letter):
    result = fit(letter * 70_000, letter * 70_000)
    assert MAX_OUTPUT * 0.95 < sent_size(result["stdout"]) + sent_size(result["stderr"]) <= MAX_OUTPUT
    assert result["stderr"]
    assert result["truncated"]


def test_an_error_message_survives_a_flood_and_small_output_is_untouched():
    assert fit("x" * 70_000, "the reason")["stderr"] == "the reason"
    assert fit("out", "err") == {"stdout": "out", "stderr": "err", "truncated": False}


def test_the_sandbox_settings():
    """Guards against someone loosening them by accident. prove_code.py shows what each one is for."""
    options = command("name", "mark")
    for option in ("--runtime=runsc", "--network=none", "--dns=127.0.0.1", "--read-only", "--cap-drop=ALL", "--user=65534:65534",
                   "--security-opt=no-new-privileges", "--memory=256m", "--memory-swap=256m", "--cpus=1",
                   "--pids-limit=64", "--log-driver=none", "--cgroup-parent=blast-sandbox.slice"):
        assert option in options
    assert not any(option.startswith(("-v", "--volume", "--mount", "--privileged", "-e", "--env")) for option in options)


def out(stderr: bytes, stdout: bytes = b"") -> dict:
    return {"stdout": stdout, "stderr": stderr}


def test_finish_reports_the_exit_code_only_when_docker_itself_ended_cleanly():
    # The shell prints the end mark on a normal finish and docker exits 0. That is the only case we trust.
    assert finish(out(b"MK\nhello\n\nMK 7\n"), "MK", None, 0) == {
        "exit_code": 7, "stopped": None, "stdout": "", "stderr": "hello\n"}


def test_finish_treats_a_faked_end_mark_after_a_kill_as_killed():
    # docker exited non-zero: the sandbox was killed and the code printed the mark itself to look clean.
    killed = finish(out(b"MK\noutput\n\nMK 0\n"), "MK", None, 137)
    assert killed["stopped"] == "killed" and killed["exit_code"] is None


def test_finish_never_passes_a_long_forged_exit_code_to_int():
    forged = finish(out(b"MK\n\nMK " + b"9" * 5000 + b"\n"), "MK", None, 0)
    assert forged["exit_code"] is None and forged["stopped"] == "killed"


def test_finish_keeps_the_reason_we_already_have_and_strips_the_mark():
    stopped = finish(out(b"MK\nx\n\nMK 0\n"), "MK", "time", 0)
    assert stopped == {"exit_code": None, "stopped": "time", "stdout": "", "stderr": "x\n"}


def test_finish_raises_when_the_sandbox_never_started():
    with pytest.raises(NotStarted):
        finish(out(b"docker: no such image\n"), "MK", None, 1)


def test_only_the_tool_server_reaches_the_launcher_and_the_launcher_is_cleaned_up_after():
    unit = (INFRA / "blast-sandbox.socket").read_text()
    assert "SocketUser=mcpsrv\nSocketMode=0600\n" in unit
    assert "ExecStopPost=-/usr/bin/docker rm -f blast-code-%i\n" in (INFRA / "blast-sandbox@.service").read_text()
    assert "docker" not in (INFRA / "tools.service").read_text().lower()
