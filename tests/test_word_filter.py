"""The filter is only inspected here. Nothing hostile is executed on the Mac."""

import pytest

from naive.word_filter import banned_word
from prove import READ_BYPASS, READ_PLAIN


@pytest.mark.parametrize("code, word", [
    (READ_PLAIN, "open"),
    ("import os", "import"),
    ("eval('1')", "eval"),
])
def test_filter_catches_the_obvious(code, word):
    assert banned_word(code) == word


@pytest.mark.parametrize("code", ["print(sum(range(10)))", "close = 1; positions = [close]"])
def test_filter_allows_honest_code(code):
    assert banned_word(code) is None


def test_bypass_gets_past_the_filter():
    assert banned_word(READ_BYPASS) is None
