"""What several test files need: seeded data, cryptography as a reference, and mode objects."""

import os
import random
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import pyaesng

BLOCK_BYTES = 16
GCM_NONCE_BYTES = 12
TAG_BYTES = 16
COUNTER_LIMIT = 1 << 8 * BLOCK_BYTES
KEY_SIZES = (16, 24, 32)

KEY = bytes(range(16))
IV = bytes(range(0xF0, 0x100))
COUNTER_START = 5
CFB_SEGMENT_BYTES = 4
MODE_NAMES = ("ECB", "CBC", "CFB", "OFB", "CTR")
# Around the smallest and the largest batch of the engine, and a smaller one behind the largest.
BATCH_EDGES = (0, 1, 3, 4, 5, 64, 511, 512, 513, 515, 516, 1023, 1024, 1025)

PACKAGE = Path(pyaesng.__file__).resolve().parent
KEY_ADVICE = (
    "Make one with generate_key(), or from a password with hashlib.scrypt as in "
    "https://github.com/Zikithezikit/pyaesng/wiki/Guide#keys"
)
CUT_OFF_ADVICE = "It was cut off, or it still needs base64.b64decode()"
WRONG_PADDING = "the padding is wrong: wrong key or iv, or the data was changed or never padded"
WRONG_TAG = "wrong key, nonce or associated data, or the data was changed"


def exactly(message: str) -> str:
    return f"^{re.escape(message)}$"


def run_python(*arguments: str) -> "subprocess.CompletedProcess[str]":
    environment = {**os.environ, "PYTHONPATH": str(PACKAGE.parent)}
    # Each test says itself which warnings are errors.
    environment.pop("PYTHONWARNINGS", None)
    return subprocess.run(  # noqa: S603 -- runs this Python on code from the tests
        [sys.executable, *arguments],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )


def peak_memory(call: Callable[[], object]) -> int:
    """Return how many bytes a call needs at most, on top of what existed before it."""
    tracemalloc = pytest.importorskip("tracemalloc", reason="PyPy doesn't have it")
    tracemalloc.start()
    try:
        call()
        return int(tracemalloc.get_traced_memory()[1])
    finally:
        tracemalloc.stop()


def random_bytes(rng: random.Random, size: int) -> bytes:
    # getrandbits(0) raises on Python 3.8.
    return rng.getrandbits(8 * size).to_bytes(size, "big") if size else b""


def seeded_bytes(seed: int, size: int) -> bytes:
    return random_bytes(random.Random(seed), size)


def reference_ecb(key: bytes, data: bytes) -> bytes:
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(data)  # noqa: S305


def reference_ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(data)


def make_mode(library: ModuleType, name: str, iv: Any = IV) -> Any:
    """Create a mode of pyaes or pyaesng. The arguments are the same for both."""
    mode = getattr(library, "AESModeOfOperation" + name)
    if name == "ECB":
        return mode(KEY)
    if name == "CTR":
        return mode(KEY, library.Counter(COUNTER_START))
    if name == "CFB":
        return mode(KEY, iv, CFB_SEGMENT_BYTES)
    return mode(KEY, iv)
