import importlib
import re
from importlib import metadata
from pathlib import Path
from types import ModuleType
from typing import Callable, List, Set

import pyaes
import pytest

import pyaesng
from pyaesng import blockfeeder
from support import exactly, run_python

MODE_CLASSES = [
    "AESModeOfOperationECB",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCFB",
    "AESModeOfOperationOFB",
    "AESModeOfOperationCTR",
]
# For its own use, not part of its API.
IMPORTS_OF_PYAES = {"copy", "struct", "xrange"}
ROOT = Path(__file__).parent.parent
README = ROOT / "README.md"
GUIDE = ROOT / "docs" / "guide.md"
MIGRATION = ROOT / "docs" / "migration.md"

SHORT_READS = """
import io
import random
import sys

sys.path.insert(0, sys.argv[1])
from recipe import decrypt_file, encrypt_file, iv, key

import pyaesng


class ShortReads(io.BytesIO):
    def read(self, size=-1):
        return super().read(random.randint(1, 50))


random.seed(7)
for size in (0, 1, 15, 16, 17, 1000):
    data = random.getrandbits(8 * size + 8).to_bytes(size + 1, "big")[:size]
    encrypted, decrypted = io.BytesIO(), io.BytesIO()
    encrypt_file(ShortReads(data), encrypted, key, iv)
    assert encrypted.getvalue() == pyaesng.encrypt_cbc(data, key, iv)
    decrypt_file(ShortReads(encrypted.getvalue()), decrypted, key, iv)
    assert decrypted.getvalue() == data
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


def test_importing_pyaesng_loads_only_the_standard_library() -> None:
    result = run_python("-c", THIRD_PARTY_IMPORTS)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize("page", [README, GUIDE], ids=lambda page: page.name)
def test_the_errors_on_the_pages_are_the_real_ones(page: Path) -> None:
    examples = re.findall(r"^(pyaesng\..*)\n(\w+): (.*)$", page.read_text(), re.MULTILINE)
    assert examples
    names = {"pyaesng": pyaesng, "key": pyaesng.generate_key(), "iv": bytes(16)}
    for call, error, message in examples:
        with pytest.raises(getattr(pyaesng, error), match=exactly(message)):
            eval(call, names)  # noqa: S307 -- our own pages


@pytest.mark.parametrize(
    "page",
    [README, GUIDE, ROOT / "examples" / "README.md"],
    ids=lambda page: page.relative_to(ROOT).as_posix(),
)
def test_the_links_to_our_own_files_lead_somewhere(page: Path) -> None:
    on_github = r"https://github\.com/Zikithezikit/pyaesng/(?:blob|tree)/main/"
    links = re.findall(r"\]\(([^)#]+)", page.read_text())
    ours = [ROOT / re.sub(on_github, "", link) for link in links if re.match(on_github, link)]
    ours += [page.parent / link for link in links if "://" not in link]
    assert ours
    assert [path for path in ours if not path.exists()] == []


def python_samples(page: Path) -> List[str]:
    samples: List[str] = re.findall(r"```python\n(.*?)```", page.read_text(), re.DOTALL)
    assert samples
    return samples


@pytest.mark.parametrize("page", [README, GUIDE, MIGRATION], ids=lambda page: page.name)
def test_the_samples_run_as_they_are(page: Path) -> None:
    for sample in python_samples(page):
        result = run_python("-c", sample)
        assert result.returncode == 0, result.stderr


def test_the_file_recipe_for_cbc_copes_with_short_reads(tmp_path: Path) -> None:
    recipe = next(sample for sample in python_samples(MIGRATION) if "def encrypt_file" in sample)
    (tmp_path / "recipe.py").write_text(recipe)
    result = run_python("-c", SHORT_READS, str(tmp_path))
    assert result.returncode == 0, result.stderr
