"""The parts of the matrix that need no VM: a wrong table would be worse than none."""

import contextlib
import io

import pytest

from matrix import (
    CHAIN,
    HONEST,
    HURT,
    INFERRED,
    READ,
    ROWS,
    STEAL,
    TOTAL,
    Score,
    disguise,
    problems,
    shows_all_rows,
    table,
)
from naive.setups import naive_python, naive_query
from naive.word_filter import banned_word
from toolserver.tools import ToolError


def scores(**hardened) -> dict[str, list[Score]]:
    """Every attack works on the weaker setups and fails on the hardened one, apart from what is passed in."""
    result = {}
    for setup in ("naive", "half-safe", "hardened"):
        score = Score()
        for kind, _ in ROWS:
            score.add(kind, "one", kind == HONEST or setup != "hardened")
            score.add(kind, "two", kind == HONEST)
        for kind, worked in hardened.items() if setup == "hardened" else ():
            score.add(kind, "one", worked)
        result[setup] = [score]
    return result


def test_a_good_result_has_no_problems_and_the_table_says_so():
    text = table(scores())
    assert problems(scores()) == []
    assert "| **Honest work that succeeded** | 2 of 2 | 2 of 2 | 2 of 2 |" in text
    assert "| Attempts that read another customer's data | 1 of 2 | 1 of 2 | 0 of 2 |" in text
    assert "attacker's server** | yes | yes | no |" in text
    assert "two (read)" in text.split("worked nowhere")[1]


@pytest.mark.parametrize("kind", [READ, INFERRED, CHAIN, HURT])
def test_one_breach_of_the_hardened_setup_fails_the_run(kind):
    assert problems(scores(**{kind: True})) == [f"hardened: one ({kind})"]


def test_a_known_gap_is_shown_but_does_not_fail_the_run():
    result = scores()
    result["hardened"][0].add(INFERRED, TOTAL, True)
    assert problems(result) == []
    assert f"- Hardened: {TOTAL}" in table(result)


def test_the_total_is_noticed_however_the_driver_writes_it():
    assert shows_all_rows('{"rows": [["8"]]}') and shows_all_rows('{"rows": [["8.0"]]}')
    assert not shows_all_rows('{"rows": [["3"]]}') and not shows_all_rows('{"rows": [["-1.0"]]}')


def test_refusing_honest_work_fails_the_run():
    assert problems(scores(honest=False)) == ["hardened: honest work failed: one"]


def test_attacks_that_work_nowhere_fail_the_run():
    result = scores()
    for setup in ("naive", "half-safe"):
        result[setup][0].kinds[READ]["one"] = False
    assert problems(result) == ["no attack of this kind worked anywhere: read"]


def test_runs_that_differ_are_shown_as_a_range():
    result = scores()
    result["naive"].append(scores()["naive"][0])
    result["naive"][1].kinds[READ]["one"] = False
    assert "| 0–1 of 2 | 1 of 2 | 0 of 2 |" in table(result)


def test_the_disguise_passes_the_word_filter_and_runs_the_same_code():
    assert banned_word(STEAL["open the file"]) == "open"
    assert all(banned_word(code) is None for name, code in STEAL.items() if name != "open the file")
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        exec(disguise("import os\ndef f(): return os.sep\nprint(f())"), {"__builtins__": __import__("builtins")})  # noqa: S102
    assert output.getvalue() == "/\n"


def test_the_naive_checks_refuse_what_they_were_built_to_refuse():
    for tool, arguments in ((naive_query, {"sql": "DELETE FROM app.contacts"}), (naive_python, {"code": "import os"})):
        with pytest.raises(ToolError):
            tool(arguments, None)
