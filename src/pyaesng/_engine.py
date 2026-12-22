"""Chooses between the table rounds and the bitsliced cipher.

Blocks that don't depend on each other go through ``Bitslice``, always in the largest batch that
fits. A tail of ``_PADDED_FROM`` blocks or more is padded to fill the smallest batch. Shorter tails
and the chained modes go through the tables.
"""

import sys
from functools import cached_property
from itertools import repeat
from typing import Dict, Iterator, List, Tuple

from ._bitslice import Bitslice
from ._rounds import CBC_ENCRYPT, CTR_KEYSTREAM, DECRYPT_BLOCK, ENCRYPT_BLOCK, OFB_KEYSTREAM
from ._schedule import BLOCK_BYTES, BLOCK_WORDS, Key, Words, expand_key, invert_schedule

LARGEST_BATCH = 1024

# PyPy compiles the table rounds to machine code, which beats its big integers several times
# over, so nothing is bitsliced there.
LANES: Tuple[int, ...] = () if sys.implementation.name == "pypy" else (LARGEST_BATCH, 256, 64)

# The smallest batch takes as long as 17 to 29 blocks through the tables. That depends on the Python
# version, the key size, the direction and whether the round keys are ready.
_PADDED_FROM = 28

COUNTER_LIMIT = 1 << 8 * BLOCK_BYTES

# For each batch size, blocks that all hold 1, and blocks that count up from 0.
_COUNTER_STEPS = {
    lanes: (
        int.from_bytes((1).to_bytes(BLOCK_BYTES, "big") * lanes, "big"),
        int.from_bytes(b"".join([n.to_bytes(BLOCK_BYTES, "big") for n in range(lanes)]), "big"),
    )
    for lanes in LANES
}


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR two byte strings of the same length."""
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).to_bytes(len(left), "big")


class Engine:
    """AES with one key, for any number of blocks.

    The methods take and return whole blocks as ``bytes`` and leave checking to the caller. The
    round keys for a batch size stay prepared, about 380 KB for AES-256 when all sizes are used.
    """

    def __init__(self, key: Key) -> None:
        self._words = expand_key(key)
        self._rounds = len(self._words) // BLOCK_WORDS - 1
        self._bitslices: Dict[int, Bitslice] = {}

    @cached_property
    def _inverse_words(self) -> Words:
        return invert_schedule(self._words)

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt one block with the tables."""
        return ENCRYPT_BLOCK[self._rounds](block, self._words)

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt one block with the tables."""
        return DECRYPT_BLOCK[self._rounds](block, self._inverse_words)

    def encrypt_blocks(self, data: bytes) -> bytes:
        """Encrypt any number of blocks, each on its own."""
        batches, blocks = self._split(data)
        return b"".join(
            [bitslice.encrypt(batch) for bitslice, batch in batches]
            + [self.encrypt_block(block) for block in blocks]
        )[: len(data)]

    def decrypt_blocks(self, data: bytes) -> bytes:
        """Decrypt any number of blocks, each on its own."""
        batches, blocks = self._split(data)
        return b"".join(
            [bitslice.decrypt(batch) for bitslice, batch in batches]
            + [self.decrypt_block(block) for block in blocks]
        )[: len(data)]

    def cbc_encrypt(self, data: bytes, iv: bytes) -> bytes:
        """Encrypt in CBC mode. The last block of the result is the next ``iv``."""
        return CBC_ENCRYPT[self._rounds](data, self._words, iv)

    def ofb_keystream(self, iv: bytes, blocks: int) -> bytes:
        """Return keystream for OFB mode. Its last block is the next ``iv``."""
        return OFB_KEYSTREAM[self._rounds](iv, self._words, blocks)

    def ctr_keystream(self, start: int, blocks: int) -> bytes:
        """Encrypt the counter blocks ``start``, ``start + 1`` and so on, modulo 2**128."""
        keystream = []
        missing = blocks
        for lanes in _batch_sizes(blocks):
            keystream.append(self._bitslice(lanes).encrypt(_counter_blocks(start, lanes)))
            start = (start + lanes) % COUNTER_LIMIT
            missing -= lanes
        if missing > 0:
            keystream.append(CTR_KEYSTREAM[self._rounds](start, self._words, missing))
        return b"".join(keystream)[: BLOCK_BYTES * blocks]

    def _bitslice(self, lanes: int) -> Bitslice:
        if lanes not in self._bitslices:
            self._bitslices[lanes] = Bitslice(self._words, lanes)
        return self._bitslices[lanes]

    def _split(self, data: bytes) -> Tuple[List[Tuple[Bitslice, bytes]], List[bytes]]:
        """Cut data into batches, each with the ``Bitslice`` that takes it, and single blocks."""
        batches = []
        start = 0
        for lanes in _batch_sizes(len(data) // BLOCK_BYTES):
            end = start + BLOCK_BYTES * lanes
            batches.append(
                (self._bitslice(lanes), data[start:end].ljust(BLOCK_BYTES * lanes, b"\0"))
            )
            start = end
        return batches, [
            data[offset : offset + BLOCK_BYTES] for offset in range(start, len(data), BLOCK_BYTES)
        ]


def _batch_sizes(blocks: int) -> Iterator[int]:
    """Yield the batches for a number of blocks, largest first.

    They can add up to more than ``blocks``, because a tail of ``_PADDED_FROM`` blocks or more gets
    a whole batch.
    """
    for lanes in LANES:
        yield from repeat(lanes, blocks // lanes)
        blocks %= lanes
    if LANES and blocks >= _PADDED_FROM:
        yield min(LANES)


def _counter_blocks(start: int, lanes: int) -> bytes:
    """Pack the counters ``start``, ``start + 1`` and so on, modulo 2**128, into blocks.

    One multiplication and one addition fill the whole batch. Packing the counters one by one
    makes CTR 5 to 9 percent slower.
    """
    ones, steps = _COUNTER_STEPS[lanes]
    counters = start * ones + steps
    wrapped = start + lanes - COUNTER_LIMIT
    if wrapped > 0:
        # Each counter past 2**128 has carried a one into the block before it. Take those back.
        counters -= (ones % COUNTER_LIMIT**wrapped) * COUNTER_LIMIT
    return counters.to_bytes(BLOCK_BYTES * lanes, "big")
