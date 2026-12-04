import os
from pathlib import Path

import pytest

TESTS_DIRECTORY = Path(__file__).resolve().parent


def repository_root():
    """The fastslhdsa repository (FASTSLHDSA_REPOSITORY, else three levels above this file)."""
    explicit = os.environ.get("FASTSLHDSA_REPOSITORY")
    root = Path(explicit) if explicit else TESTS_DIRECTORY.parent.parent.parent
    return root


@pytest.fixture(scope="session")
def vectors_directory():
    directory = repository_root() / "vectors" / "acvp"
    if not (directory / "keyGen").is_dir():
        pytest.fail(
            f"ACVP vectors not found under {directory}; run the tests from a checkout of the repository "
            "or set FASTSLHDSA_REPOSITORY to one"
        )
    return directory


@pytest.fixture(scope="session")
def header_directory():
    directory = repository_root() / "include"
    if not (directory / "fastslhdsa.h").is_file():
        pytest.fail(f"include/fastslhdsa.h not found under {repository_root()}")
    return directory
