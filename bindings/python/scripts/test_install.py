#!/usr/bin/env python3
"""Installs fastslhdsa into fresh virtual environments and runs the tests
against the installed package (never the source tree).

  scripts/test_install.py --git file:///path/to/fastslhdsa      # pip install git+URL#subdirectory=bindings/python
  scripts/test_install.py --git https://github.com/gakonst/fastslhdsa@master
  scripts/test_install.py --wheels dist/python                    # the wheel for this platform from a directory
  scripts/test_install.py --source .                              # pip install bindings/python (local checkout)

--python VERSION (repeatable) picks interpreters through uv (uv venv --python);
without it the interpreter running this script is used. Extra arguments after
-- go to pytest.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
REPOSITORY = PROJECT.parent.parent


def create_environment(directory: Path, python: str | None) -> Path:
    if python is None:
        venv.EnvBuilder(with_pip=True, clear=True).create(directory)
    else:
        uv = shutil.which("uv")
        if uv is None:
            sys.exit("--python needs uv on PATH (https://docs.astral.sh/uv/)")
        subprocess.run([uv, "venv", "--quiet", "--seed", "--python", python, str(directory)], check=True)
    scripts = directory / ("Scripts" if os.name == "nt" else "bin")
    return scripts / ("python.exe" if os.name == "nt" else "python")


def install(interpreter: Path, arguments: argparse.Namespace) -> None:
    pip = [str(interpreter), "-m", "pip", "install", "--quiet", "--no-cache-dir"]
    if arguments.git:
        requirement = f"fastslhdsa @ git+{arguments.git}#subdirectory=bindings/python"
        subprocess.run(pip + [requirement], check=True)
    elif arguments.wheels:
        subprocess.run(pip + ["--no-index", "--find-links", str(Path(arguments.wheels).resolve()), "fastslhdsa"], check=True)
    else:
        subprocess.run(pip + [str(Path(arguments.source).resolve() / "bindings" / "python")], check=True)
    subprocess.run(pip + ["pytest"], check=True)


def run_tests(interpreter: Path, pytest_arguments: list, work: Path) -> int:
    environment = dict(os.environ)
    environment.pop("FASTSLHDSA_LIBRARY", None)
    environment.setdefault("FASTSLHDSA_REPOSITORY", str(REPOSITORY))
    command = [str(interpreter), "-m", "pytest", "-p", "no:cacheprovider", str(PROJECT / "tests")] + pytest_arguments
    tests = subprocess.run(command, cwd=work, env=environment)
    example = subprocess.run([str(interpreter), str(PROJECT / "examples" / "quickstart.py")], cwd=work, env=environment)
    return tests.returncode or example.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--git", help="git URL of the repository (optionally @ref)")
    source.add_argument("--wheels", help="directory holding built wheels")
    source.add_argument("--source", help="path of a repository checkout")
    parser.add_argument("--python", action="append", help="interpreter version for uv, repeatable")
    parser.add_argument("pytest_arguments", nargs="*")
    arguments = parser.parse_args()
    failures = 0
    for python in arguments.python or [None]:
        with tempfile.TemporaryDirectory(prefix="fastslhdsa-install-") as work:
            interpreter = create_environment(Path(work) / "venv", python)
            print(f"== {python or sys.version.split()[0]}: installing", flush=True)
            install(interpreter, arguments)
            code = run_tests(interpreter, arguments.pytest_arguments, Path(work))
            print(f"== {python or sys.version.split()[0]}: {'passed' if code == 0 else 'FAILED'}", flush=True)
            failures += code != 0
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
