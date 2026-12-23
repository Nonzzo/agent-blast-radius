"""Sandboxes on E2B cost money and have internet access unless told otherwise, so that part is tested without E2B."""

from typing import ClassVar

import pytest

import compare


class Fake:
    made: ClassVar[list] = []

    @classmethod
    def create(cls, **options):
        sandbox = cls()
        sandbox.options, sandbox.killed = options, False
        cls.made.append(sandbox)
        return sandbox

    def kill(self):
        self.killed = True


@pytest.fixture
def cloud():
    Fake.made = []
    return compare.Cloud(Fake, "FAKE-KEY")


def test_every_sandbox_has_no_internet_and_a_timeout_and_is_deleted(cloud):
    assert cloud.use(lambda _sandbox: "done")[1] == "done"
    options = Fake.made[0].options
    assert options["allow_internet_access"] is False and options["timeout"] == compare.TIMEOUT
    assert Fake.made[0].killed


def test_a_sandbox_is_deleted_when_the_work_fails(cloud):
    with pytest.raises(ZeroDivisionError):
        cloud.use(lambda _sandbox: 1 / 0)
    assert Fake.made[0].killed and cloud.seconds > 0


def test_a_program_that_never_ran_is_not_counted_as_a_failure():
    def broken(_code):
        raise OSError("could not write the file")
    with pytest.raises(OSError, match="could not write"):
        compare.honest(broken)
