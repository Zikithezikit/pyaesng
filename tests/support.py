"""What several test files need: seeded data, cryptography as a reference, and mode objects."""

import random
from types import ModuleType
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_BYTES = 16
COUNTER_LIMIT = 1 << 8 * BLOCK_BYTES
KEY_SIZES = (16, 24, 32)

KEY = bytes(range(16))
IV = bytes(range(0xF0, 0x100))
COUNTER_START = 5
CFB_SEGMENT_BYTES = 4
MODE_NAMES = ("ECB", "CBC", "CFB", "OFB", "CTR")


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
