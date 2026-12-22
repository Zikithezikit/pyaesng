import hashlib
import importlib
import random
import re
import sys
import urllib.request
import zipfile
from io import BytesIO
from pathlib import Path
from types import ModuleType
from typing import Dict, Iterator, Tuple

import pytest

from support import BLOCK_BYTES, COUNTER_LIMIT, KEY_SIZES, random_bytes

WHEEL_URL = (
    "https://files.pythonhosted.org/packages/82/33/"
    "30d84b58c52231ae6b3e6b918cee4a8a040338eef814e4e57217e849f18a/"
    "telethon-1.46.0-py3-none-any.whl"
)
WHEEL_SHA256 = "c56e55e4a1f95fde556fe13459a542fc758e8ba501c0bf76f2fc5d8409fa81cb"
DOWNLOAD_TIMEOUT_SECONDS = 60
CRYPTO_MODULES = ("aes", "aesctr")
# Stands in for telethon/crypto/libssl.py: no OpenSSL, so Telethon falls back to pyaes.
NO_LIBSSL = "encrypt_ige = None\ndecrypt_ige = None\n"

IGE_IV_BYTES = 2 * BLOCK_BYTES
IGE_MESSAGES = 300
MAX_IGE_BLOCKS = 64
CTR_STREAMS = 24
CTR_CHUNKS_PER_STREAM = 30
MAX_CTR_CHUNK = 300
NEAR_WRAP_BLOCKS = 100
SEED = 1046

TelethonModules = Dict[str, Tuple[ModuleType, ModuleType]]


def telethon_wheel(directory: Path) -> bytes:
    path = directory / WHEEL_URL.rsplit("/", 1)[1]
    if path.exists():
        wheel = path.read_bytes()
    else:
        try:
            with urllib.request.urlopen(WHEEL_URL, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
                wheel = response.read()
        except OSError as error:
            pytest.fail(f"Telethon 1.46.0 is not cached and cannot be downloaded: {error}")
    if hashlib.sha256(wheel).hexdigest() != WHEEL_SHA256:
        pytest.fail(f"refusing {path}: its SHA-256 is not {WHEEL_SHA256}")
    if not path.exists():
        path.write_bytes(wheel)
    return wheel


@pytest.fixture(scope="module")
def telethon(
    pytestconfig: pytest.Config, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[TelethonModules]:
    """Load Telethon's aes and aesctr twice: on pyaes as shipped, and renamed to pyaesng."""
    cache = getattr(pytestconfig, "cache", None)
    # Without the cache plugin (-p no:cacheprovider) every run downloads again.
    wheel_directory = cache.mkdir("telethon") if cache else tmp_path_factory.mktemp("wheel")
    root = tmp_path_factory.mktemp("telethon")
    with zipfile.ZipFile(BytesIO(telethon_wheel(wheel_directory))) as wheel:
        sources = {
            name: wheel.read(f"telethon/crypto/{name}.py").decode() for name in CRYPTO_MODULES
        }
    for library in ("pyaes", "pyaesng"):
        package = root / f"telethon_on_{library}"
        package.mkdir()
        (package / "__init__.py").write_text("")
        (package / "libssl.py").write_text(NO_LIBSSL)
        for name, source in sources.items():
            (package / f"{name}.py").write_text(re.sub(r"\bpyaes\b", library, source))

    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(sys.modules, "cryptg", None)
        patch.syspath_prepend(str(root))
        yield {
            name: (
                importlib.import_module(f"telethon_on_pyaes.{name}"),
                importlib.import_module(f"telethon_on_pyaesng.{name}"),
            )
            for name in CRYPTO_MODULES
        }


def test_the_renamed_ige_matches_the_original(telethon: TelethonModules) -> None:
    original, renamed = telethon["aes"]
    assert original.cryptg is None
    assert renamed.cryptg is None
    rng = random.Random(SEED)
    for _ in range(IGE_MESSAGES):
        key = random_bytes(rng, rng.choice(KEY_SIZES))
        iv = random_bytes(rng, IGE_IV_BYTES)
        # Whole blocks only: Telethon pads anything else with os.urandom.
        message = random_bytes(rng, BLOCK_BYTES * rng.randrange(MAX_IGE_BLOCKS))
        ciphertext = original.AES.encrypt_ige(message, key, iv)
        assert renamed.AES.encrypt_ige(message, key, iv) == ciphertext
        assert renamed.AES.decrypt_ige(ciphertext, key, iv) == message
        garbage = random_bytes(rng, len(message))
        assert renamed.AES.decrypt_ige(garbage, key, iv) == original.AES.decrypt_ige(
            garbage, key, iv
        )


def test_the_renamed_ctr_matches_the_original(telethon: TelethonModules) -> None:
    original, renamed = telethon["aesctr"]
    rng = random.Random(SEED)
    for stream in range(CTR_STREAMS):
        key = random_bytes(rng, rng.choice(KEY_SIZES))
        if stream % 2:
            iv = (COUNTER_LIMIT - rng.randrange(1, NEAR_WRAP_BLOCKS)).to_bytes(BLOCK_BYTES, "big")
        else:
            iv = random_bytes(rng, BLOCK_BYTES)
        reference = original.AESModeCTR(key, iv)
        cipher = renamed.AESModeCTR(key, iv)
        for _ in range(CTR_CHUNKS_PER_STREAM):
            chunk = random_bytes(rng, rng.randrange(MAX_CTR_CHUNK))
            method = rng.choice(("encrypt", "decrypt"))
            assert getattr(cipher, method)(chunk) == getattr(reference, method)(chunk)
