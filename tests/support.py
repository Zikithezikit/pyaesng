"""What several test files need: seeded data."""

import random

BLOCK_BYTES = 16
COUNTER_LIMIT = 1 << 8 * BLOCK_BYTES
KEY_SIZES = (16, 24, 32)


def random_bytes(rng: random.Random, size: int) -> bytes:
    # getrandbits(0) raises on Python 3.8.
    return rng.getrandbits(8 * size).to_bytes(size, "big") if size else b""


def seeded_bytes(seed: int, size: int) -> bytes:
    return random_bytes(random.Random(seed), size)
