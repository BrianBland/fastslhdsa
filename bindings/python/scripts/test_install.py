#!/usr/bin/env python3
"""Installs fastslhdsa into fresh virtual environments and runs the tests
against the installed package (never the source tree).

  scripts/test_install.py --git file:///path/to/fastslhdsa      # pip install git+URL#subdirectory=bindings/python
  scripts/test_install.py --git https://github.com/gakonst/fastslhdsa@master
  scripts/test_install.py --wheels dist/python                    # the wheel for this platform from a directory
  scripts/test_install.py --source .                              # pip install bindings/python (local checkout)

--git and --source build the wheel once with pip (the same PEP 517 build that
pip install runs, compiling the library with Zig) and install that wheel into
each environment; the wheel is py3-none-<platform>, valid for every Python
version. --python VERSION (repeatable) picks interpreters through uv
(uv venv --python); without it the interpreter running this script is used.
--work-dir keeps the environments and the built wheel (default: a temporary
directory); --reuse-wheel installs a wheel already in <work-dir>/wheels.
Extra arguments after -- go to pytest.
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


def build_wheel(interpreter: Path, arguments: argparse.Namespace, wheels: Path) -> Path:
    existing = sorted(wheels.glob("fastslhdsa-*.whl"))
    if arguments.reuse_wheel and existing:
        return existing[-1]
    shutil.rmtree(wheels, ignore_errors=True)
    if arguments.git:
        requirement = f"fastslhdsa @ git+{arguments.git}#subdirectory=bindings/python"
    else:
        requirement = str(Path(arguments.source).resolve() / "bindings" / "python")
    command = [str(interpreter), "-m", "pip", "wheel", "--no-deps", "--no-cache-dir", "--wheel-dir", str(wheels), requirement]
    subprocess.run(command, check=True)
    built = sorted(wheels.glob("fastslhdsa-*.whl"))
    assert len(built) == 1, built
    return built[0]


def install(interpreter: Path, arguments: argparse.Namespace, wheels: Path) -> None:
    pip = [str(interpreter), "-m", "pip", "install", "--quiet", "--no-cache-dir"]
    if arguments.wheels:
        wheels = Path(arguments.wheels).resolve()
    subprocess.run(pip + ["--no-index", "--find-links", str(wheels), "fastslhdsa"], check=True)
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
    parser.add_argument("--work-dir", help="keep environments and the built wheel here")
    parser.add_argument("--reuse-wheel", action="store_true", help="install the wheel already in <work-dir>/wheels")
    parser.add_argument("pytest_arguments", nargs="*")
    arguments = parser.parse_args()
    failures = 0
    with tempfile.TemporaryDirectory(prefix="fastslhdsa-install-") as temporary:
        work = Path(arguments.work_dir).resolve() if arguments.work_dir else Path(temporary)
        wheels = work / "wheels"
        for index, python in enumerate(arguments.python or [None]):
            label = python or sys.version.split()[0]
            environment = work / f"venv-{label}"
            shutil.rmtree(environment, ignore_errors=True)
            interpreter = create_environment(environment, python)
            if index == 0 and not arguments.wheels:
                print(f"== building the wheel ({'git ' + arguments.git if arguments.git else 'source'})", flush=True)
                print(f"== built {build_wheel(interpreter, arguments, wheels).name}", flush=True)
            print(f"== {label}: installing", flush=True)
            install(interpreter, arguments, wheels)
            code = run_tests(interpreter, arguments.pytest_arguments, work)
            print(f"== {label}: {'passed' if code == 0 else 'FAILED'}", flush=True)
            failures += code != 0
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
