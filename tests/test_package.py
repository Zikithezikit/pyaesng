import importlib
import os
import re
import subprocess
import sys
from importlib import metadata
from pathlib import Path
from types import ModuleType
from typing import Callable, Set

import pyaes
import pytest

import pyaesng
from pyaesng import blockfeeder

MODE_CLASSES = [
    "AESModeOfOperationECB",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCFB",
    "AESModeOfOperationOFB",
    "AESModeOfOperationCTR",
]
# For its own use, not part of its API.
IMPORTS_OF_PYAES = {"copy", "struct", "xrange"}
PACKAGE_PARENT = str(Path(pyaesng.__file__).resolve().parent.parent)
README = Path(__file__).parent.parent / "README.md"

INSTALL_AS_PYAES = """
import sys

import pyaesng
from pyaesng import aes, blockfeeder, util

pyaesng.install_as_pyaes()
import pyaes
import pyaes.aes
import pyaes.blockfeeder
from pyaes.util import strip_PKCS7_padding

pyaesng.install_as_pyaes()
assert pyaes is pyaesng
assert sys.modules["pyaes.aes"] is aes
assert sys.modules["pyaes.blockfeeder"] is blockfeeder
assert sys.modules["pyaes.util"] is util
assert strip_PKCS7_padding is util.strip_PKCS7_padding
"""

INSTALL_AFTER_THE_REAL_PYAES = """
import pyaes
import pyaesng

try:
    pyaesng.install_as_pyaes()
except RuntimeError:
    print("refused")
"""

THIRD_PARTY_IMPORTS = """
import sys
import sysconfig

before = set(sys.modules)
import pyaesng

site_packages = (sysconfig.get_path("purelib"), sysconfig.get_path("platlib"))
for name in sorted(set(sys.modules) - before):
    path = getattr(sys.modules[name], "__file__", None) or ""
    if path.startswith(site_packages) and name.partition(".")[0] != "pyaesng":
        print(name)
"""


def run_python(code: str) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(  # noqa: S603 -- runs this Python on code from this file
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONPATH": PACKAGE_PARENT},
    )


def public_names(module: ModuleType) -> Set[str]:
    return {name for name in vars(module) if not name.startswith("_")} - IMPORTS_OF_PYAES


def star_import_names(module: ModuleType) -> Set[str]:
    return set(getattr(module, "__all__", public_names(module)))


@pytest.mark.parametrize("names", [public_names, star_import_names])
@pytest.mark.parametrize("module_name", ["pyaes", "pyaes.aes", "pyaes.blockfeeder", "pyaes.util"])
def test_every_name_of_pyaes_is_in_pyaesng(
    module_name: str, names: Callable[[ModuleType], Set[str]]
) -> None:
    original = importlib.import_module(module_name)
    replacement = importlib.import_module(module_name.replace("pyaes", "pyaesng", 1))
    assert names(original) - names(replacement) == set()


@pytest.mark.parametrize("class_name", MODE_CLASSES)
def test_mode_names_are_those_of_pyaes(class_name: str) -> None:
    assert getattr(pyaesng, class_name).name == getattr(pyaes, class_name).name


def test_the_table_of_modes_is_that_of_pyaes() -> None:
    assert pyaesng.AESModesOfOperation.keys() == pyaes.AESModesOfOperation.keys()
    for key, mode in pyaesng.AESModesOfOperation.items():
        assert mode.__name__ == pyaes.AESModesOfOperation[key].__name__


@pytest.mark.parametrize("name", ["PADDING_NONE", "PADDING_DEFAULT"])
def test_the_padding_options_are_those_of_pyaes(name: str) -> None:
    assert getattr(blockfeeder, name) == getattr(pyaes.blockfeeder, name)


def test_version_is_the_installed_version() -> None:
    assert metadata.version("pyaesng") == pyaesng.__version__


def test_the_version_list_agrees_with_the_version() -> None:
    assert pyaesng.__version__.startswith(".".join(map(str, pyaesng.VERSION)))


def test_the_package_is_marked_as_typed() -> None:
    assert (Path(pyaesng.__file__).parent / "py.typed").is_file()


def test_install_as_pyaes_makes_pyaes_imports_return_pyaesng() -> None:
    result = run_python(INSTALL_AS_PYAES)
    assert result.returncode == 0, result.stderr


def test_install_as_pyaes_refuses_once_the_real_pyaes_is_imported() -> None:
    result = run_python(INSTALL_AFTER_THE_REAL_PYAES)
    assert result.stdout == "refused\n", result.stderr


def test_importing_pyaesng_loads_only_the_standard_library() -> None:
    result = run_python(THIRD_PARTY_IMPORTS)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


def test_the_samples_in_the_readme_run_as_they_are() -> None:
    samples = re.findall(r"```python\n(.*?)```", README.read_text(encoding="utf-8"), re.DOTALL)
    assert samples
    for sample in samples:
        result = run_python(sample)
        assert result.returncode == 0, result.stderr
