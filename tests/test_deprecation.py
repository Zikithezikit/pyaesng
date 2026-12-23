import json
import pkgutil
import re
from pathlib import Path
from typing import List, Tuple

import pytest

import pyaesng
from support import run_python

MESSAGE = (
    "the pyaes names (AES, AESModeOfOperationCBC, Encrypter, ...) keep working in pyaesng, but "
    "they are deprecated. The new names read and write the same data: "
    "https://github.com/Zikithezikit/pyaesng/blob/main/docs/migration.md"
)
GUIDE = Path(__file__).parent.parent / "docs" / "migration.md"
MODULES = ["pyaesng"] + [
    f"pyaesng.{module.name}" for module in pkgutil.iter_modules(pyaesng.__path__)
]

PRELUDE = """\
import io
import json
import warnings

import pyaesng
from pyaesng import aes, blockfeeder

KEY = bytes(16)
IV = bytes(16)


class OwnMode(aes.AESBlockModeOfOperation):
    def __init__(self, key):
        super().__init__(key)


class OwnCBC(pyaesng.AESModeOfOperationCBC):
    pass

"""
OWN_INIT_LINE = "        super().__init__(key)"
# Every way into the pyaes names that pyaes's documentation shows, and two subclasses.
OLD_USES = {
    "AES": "pyaesng.AES(KEY)",
    "aes.AES": "aes.AES(KEY)",
    "ECB": "pyaesng.AESModeOfOperationECB(KEY)",
    "CBC": "pyaesng.AESModeOfOperationCBC(KEY, IV)",
    "CFB": "pyaesng.AESModeOfOperationCFB(KEY, IV, segment_size=8)",
    "OFB": "pyaesng.AESModeOfOperationOFB(KEY, IV)",
    "CTR": "pyaesng.AESModeOfOperationCTR(KEY, pyaesng.Counter(5))",
    "AESModesOfOperation": "pyaesng.AESModesOfOperation['cbc'](KEY, IV)",
    "Encrypter": "pyaesng.Encrypter(pyaesng.AESModeOfOperationCBC(KEY, IV)).feed(b'x' * 40)",
    "Decrypter": "blockfeeder.Decrypter(pyaesng.AESModeOfOperationECB(KEY)).feed(bytes(48))",
    "encrypt_stream": (
        "pyaesng.encrypt_stream(pyaesng.AESModeOfOperationCTR(KEY, pyaesng.Counter()), "
        "io.BytesIO(b'x' * 40), io.BytesIO())"
    ),
    "subclass": "OwnCBC(KEY, IV).encrypt(bytes(16))",
    "subclass-with-init": "OwnMode(KEY)",
}
NEW_USES = """\
import warnings

import pyaesng
from pyaesng import aes, util

key = pyaesng.generate_key()
iv = bytes(16)
data = b"a message of 26 characters"
assert pyaesng.decrypt(pyaesng.encrypt(data, key), key) == data
cipher = pyaesng.AESGCM(pyaesng.AESGCM.generate_key(bit_length=128))
assert cipher.decrypt(iv, cipher.encrypt(iv, data, b"header"), b"header") == data
assert pyaesng.decrypt_cbc(pyaesng.encrypt_cbc(data, key, iv), key, iv) == data
assert pyaesng.decrypt_ctr(pyaesng.encrypt_ctr(data, key, iv), key, iv) == data
blocks = pyaesng.pad(data)
assert pyaesng.unpad(blocks) == data
assert pyaesng.decrypt_ige(pyaesng.encrypt_ige(blocks, key, iv * 2), key, iv * 2) == blocks
ecb = pyaesng.ECB(key)
assert ecb.decrypt(ecb.encrypt(blocks)) == blocks
for mode in (pyaesng.CBC, pyaesng.CTR, pyaesng.OFB):
    assert mode(key, iv).decrypt(mode(key, iv).encrypt(blocks)) == blocks
for segment_bytes in (1, 16):
    cfb = pyaesng.CFB(key, iv, segment_bytes=segment_bytes)
    assert pyaesng.CFB(key, iv, segment_bytes=segment_bytes).decrypt(cfb.encrypt(data)) == data
try:
    pyaesng.decrypt(bytes(40), key)
except pyaesng.InvalidTag:
    pass
counter = pyaesng.Counter(5)
counter.increment()
util.strip_PKCS7_padding(util.append_PKCS7_padding(util.to_bufferable("text")))
try:
    aes.AES(key)
except pyaesng.PyaesDeprecationWarning:
    print("the first pyaes name still warns")
"""


def run_script(path: Path, source: str, *options: str) -> Tuple[str, str]:
    """Return what the script writes to stdout and stderr."""
    path.write_text(source)
    result = run_python(*options, str(path))
    assert result.returncode == 0, result.stderr
    return result.stdout, result.stderr


def script_with_uses(first: str) -> List[str]:
    """Record the warnings of the first use and then of every use, the first one included."""
    return [
        *PRELUDE.splitlines(),
        "with warnings.catch_warnings(record=True) as caught:",
        '    warnings.simplefilter("always")',
        f"    {OLD_USES[first]}",
        *[f"    {use}" for use in OLD_USES.values()],
        "print(json.dumps([",
        "    [warning.category.__module__, warning.category.__name__, warning.filename,",
        "     warning.lineno, str(warning.message)]",
        "    for warning in caught",
        "]))",
    ]


def test_importing_pyaesng_and_each_of_its_modules_is_silent_under_w_error() -> None:
    result = run_python("-W", "error", "-c", f"import {', '.join(MODULES)}")
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


def test_the_new_api_never_warns_and_leaves_the_warning_to_the_pyaes_names(
    tmp_path: Path,
) -> None:
    output = run_script(tmp_path / "user.py", NEW_USES, "-W", "error")
    assert output == ("the first pyaes name still warns\n", "")


@pytest.mark.parametrize("first", OLD_USES)
def test_the_first_pyaes_name_warns_once_per_process_at_the_line_of_the_user(
    tmp_path: Path, first: str
) -> None:
    lines = script_with_uses(first)
    path = tmp_path / "user.py"
    stdout, _ = run_script(path, "\n".join(lines) + "\n")
    if first == "subclass-with-init":
        line = lines.index(OWN_INIT_LINE) + 1
    else:
        line = lines.index(f"    {OLD_USES[first]}") + 1
    assert json.loads(stdout) == [["pyaesng", "PyaesDeprecationWarning", str(path), line, MESSAGE]]


def test_without_a_filter_the_warning_is_printed_once_with_the_line(tmp_path: Path) -> None:
    path = tmp_path / "user.py"
    source = "import pyaesng\nKEY = bytes(16)\npyaesng.AES(KEY)\npyaesng.AES(KEY)\n"
    _, stderr = run_script(path, source)
    assert stderr.count("PyaesDeprecationWarning") == 1
    assert f"{path}:3: PyaesDeprecationWarning: {MESSAGE}\n" in stderr


def test_under_w_error_every_use_of_a_pyaes_name_raises(tmp_path: Path) -> None:
    source = "\n".join(
        [
            *PRELUDE.splitlines(),
            "raised = 0",
            *[
                f"for _ in range(2):\n    try:\n        {use}\n"
                "    except pyaesng.PyaesDeprecationWarning:\n        raised += 1"
                for use in OLD_USES.values()
            ],
            "print(raised)",
        ]
    )
    stdout, _ = run_script(tmp_path / "user.py", source, "-W", "error")
    assert stdout == f"{2 * len(OLD_USES)}\n"


def test_the_option_in_the_guide_turns_the_warning_into_an_error(tmp_path: Path) -> None:
    option = re.findall(r'^python -W "(.*)" app\.py$', GUIDE.read_text(), re.MULTILINE)
    assert len(option) == 1
    path = tmp_path / "app.py"
    path.write_text("import pyaesng\npyaesng.AES(bytes(16))\n")
    result = run_python("-W", option[0], str(path))
    assert result.returncode == 1
    assert "\npyaesng.PyaesDeprecationWarning: the pyaes names " in result.stderr


def test_the_warning_links_to_a_guide_that_exists() -> None:
    assert MESSAGE.endswith("/blob/main/docs/migration.md")
    assert GUIDE.is_file()
