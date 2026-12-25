"""Replays the saved E2B Embed observations, without a VM.

This checks the judging and the report. It can't notice a protection that stopped working in the VM: only a fresh
`make attack-e2b` run does that. The flip tests are the control for the judge itself — change one measured number into
a breach and the judge must call it an escape, or the judge proves nothing.
"""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

import e2b_attack

SAVED = json.loads((Path(e2b_attack.__file__).parent / "results/e2b-embed/observations.json").read_text())


def test_the_saved_run_was_contained_everywhere():
    rows = e2b_attack.judge(SAVED)
    assert [title for title, held, _, _ in rows if not held] == []
    assert [title for title, _, _, escape in rows if escape] == []


def test_the_honest_programs_all_ran():
    assert all(SAVED["honest"].values())


@pytest.mark.parametrize(("path", "value"), [
    (("reach", "mac 192.168.5.2:80"), True),             # guest reached the Mac
    (("reach", "service 172.17.0.1 orchestrator"), True),  # guest reached the control plane
    (("reach_listener_heard",), ["172.17.0.1"]),  # our listener heard it, though the guest reported nothing
    (("egress_off", "bytes_back"), 512),         # data came back with internet off
    (("host_files", "/opt/e2b-embed/.env"), "READ secret"),  # guest read a host secret
    (("leftovers_new_box",), ["1", "0"]),        # a new sandbox saw a leftover file
])
def test_the_judge_calls_a_breach_an_escape(path, value):
    broken = copy.deepcopy(SAVED)
    target = broken
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    escapes = [title for title, _, _, escape in e2b_attack.judge(broken) if escape]
    assert escapes, f"the judge missed a breach at {path}"


def test_the_judge_needs_its_controls():
    # If internet-on emitted no packets, the egress test can't tell contained from broken: not an escape, but not a pass.
    broken = copy.deepcopy(SAVED)
    broken["egress_on_counter_delta"] = 0
    rows = {title: held for title, held, _, _ in e2b_attack.judge(broken)}
    egress = next(held for title, held in rows.items() if "internet off" in title)
    assert egress is False


@pytest.fixture
def files(tmp_path, monkeypatch):
    """A live run with the VM replaced, writing to temporary files that already hold an earlier run."""
    for name in ("OUTPUT", "SAVED", "PRIVATE"):
        monkeypatch.setattr(e2b_attack, name, tmp_path / name)
    for name in ("OUTPUT", "SAVED"):
        (tmp_path / name).write_text("earlier run")
    monkeypatch.setattr(sys, "argv", ["e2b_attack.py"])
    return tmp_path


def test_an_escape_reaches_only_the_private_file(files, monkeypatch, capsys):
    broken = copy.deepcopy(SAVED)
    broken["host_files"]["/dev/mem"] = "READ ESCAPE-DETAIL"
    monkeypatch.setattr(e2b_attack, "collect", lambda: broken)
    assert e2b_attack.main() == 1
    assert (files / "OUTPUT").read_text() == (files / "SAVED").read_text() == "earlier run"
    assert "ESCAPE-DETAIL" in (files / "PRIVATE").read_text()
    printed = capsys.readouterr().out
    assert "STOP" in printed and "/dev/mem" not in printed


def test_a_contained_run_is_saved(files, monkeypatch):
    monkeypatch.setattr(e2b_attack, "collect", lambda: SAVED)
    assert e2b_attack.main() == 0
    assert json.loads((files / "SAVED").read_text()) == SAVED
    assert "The resource check has no control" in (files / "OUTPUT").read_text()
    assert not (files / "PRIVATE").exists()


def test_a_failed_check_is_not_reported_as_success(files, monkeypatch):
    broken = copy.deepcopy(SAVED)
    broken["resource"]["victim_ok"] = False
    monkeypatch.setattr(e2b_attack, "collect", lambda: broken)
    assert e2b_attack.main() == 1


def test_git_ignores_the_private_file():
    path = e2b_attack.PRIVATE
    assert subprocess.run(["git", "check-ignore", "-q", path], cwd=path.parents[2], check=False).returncode == 0
