"""Signatures made through the binding verify with the C library called
directly from C, and the other way round. Needs a C compiler (CC or cc)."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fastslhdsa
from fastslhdsa import ParameterSet
from fastslhdsa._native import library_path

SOURCE = Path(__file__).resolve().parent / "c" / "crosscheck.c"


def _compiler():
    return os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")


@pytest.fixture(scope="module")
def crosscheck(tmp_path_factory, header_directory):
    compiler = _compiler()
    if compiler is None or sys.platform == "win32":
        pytest.skip("no C compiler (set CC) on this platform; the cross-check runs on Linux and macOS")
    library = library_path()
    work = tmp_path_factory.mktemp("crosscheck")
    # Link against a copy named for the linker; the run uses the installed library through rpath.
    link_directory = work / "lib"
    link_directory.mkdir()
    shutil.copy(library, link_directory / library.name)
    executable = work / "crosscheck"
    command = [
        compiler, "-std=c99", "-O1", str(SOURCE), f"-I{header_directory}", f"-L{link_directory}",
        "-lfastslhdsa", f"-Wl,-rpath,{library.parent}", "-o", str(executable),
    ]
    subprocess.run(command, check=True)
    return executable, work


def _run(crosscheck, *arguments):
    executable, work = crosscheck
    paths = []
    for index, argument in enumerate(arguments[2:]):
        path = work / f"argument{index}"
        if isinstance(argument, bytes):
            path.write_bytes(argument)
        paths.append(str(path))
    completed = subprocess.run([str(executable), arguments[0], str(arguments[1])] + paths)
    return completed.returncode, Path(paths[-1])


@pytest.mark.parametrize("parameter_set", [ParameterSet.SHA2_128S, ParameterSet.SHAKE_128F], ids=lambda p: p.fips_name)
def test_binding_and_c_agree(crosscheck, parameter_set):
    public_key, secret_key = fastslhdsa.keygen(parameter_set)
    message, context = b"cross-check message", b"ctx"
    pk, sk = public_key.to_bytes(), secret_key.export_bytes()

    binding_signature = fastslhdsa.sign(secret_key, message, context=context)
    code, _ = _run(crosscheck, "verify", parameter_set.value, pk, message, context, bytes(binding_signature))
    assert code == 0
    code, _ = _run(crosscheck, "verify", parameter_set.value, pk, message + b"!", context, bytes(binding_signature))
    assert code == 1

    code, output = _run(crosscheck, "sign", parameter_set.value, sk, message, context, None)
    assert code == 0
    assert fastslhdsa.verify(public_key, message, output.read_bytes(), context=context)

    code, output = _run(crosscheck, "sign-deterministic", parameter_set.value, sk, message, context, None)
    assert code == 0
    assert output.read_bytes() == fastslhdsa.sign_deterministic(secret_key, message, context=context)
    with fastslhdsa.Signer(secret_key, threads=2) as signer:
        assert output.read_bytes() == signer.sign_deterministic(message, context=context)
