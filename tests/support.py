"""What several test files need: seeded data, and cryptography as a reference."""

import random

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_BYTES = 16
COUNTER_LIMIT = 1 << 8 * BLOCK_BYTES
KEY_SIZES = (16, 24, 32)

KEY = bytes(range(16))


def random_bytes(rng: random.Random, size: int) -> bytes:
    # getrandbits(0) raises on Python 3.8.
    return rng.getrandbits(8 * size).to_bytes(size, "big") if size else b""


def seeded_bytes(seed: int, size: int) -> bytes:
    return random_bytes(random.Random(seed), size)


def reference_ecb(key: bytes, data: bytes) -> bytes:
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(data)  # noqa: S305


def reference_ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(data)
