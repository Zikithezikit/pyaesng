"""AES on many blocks at once, with the state of all of them in one integer.

The bytes are sorted by their place in the block, row by row of the state in FIPS 197 section 3.4.
Each place is then a run with one byte per block, and each row is four runs. One
``bytes.translate`` does SubBytes for all blocks, ShiftRows swaps runs, and MixColumns shifts the
integer by whole rows. The first run is the lowest part of the integer.
"""

import struct
from operator import itemgetter
from typing import Callable, Iterable, Tuple

from ._schedule import BLOCK_BYTES, BLOCK_WORDS, SBOX, WORD_BYTES, Words, double_each_byte

_INVERSE_SBOX = bytes.maketrans(SBOX, bytes(range(len(SBOX))))

# The place in the block of each run. FIPS 197 numbers the bytes of a block column by column.
_PLACES = [WORD_BYTES * column + row for row in range(WORD_BYTES) for column in range(BLOCK_WORDS)]
_sorted_by_place = itemgetter(*[slice(place, None, BLOCK_BYTES) for place in _PLACES])

# The runs in their new order, sections 5.1.2 and 5.3.1. Row r turns by r columns.
_SHIFT_ROWS = ((0, 4), (5, 8), (4, 5), (10, 12), (8, 10), (15, 16), (12, 15))
_INV_SHIFT_ROWS = ((0, 4), (7, 8), (4, 7), (10, 12), (8, 10), (13, 16), (12, 13))


class Batch:
    """AES on a fixed number of independent blocks per call, for one key.

    Args:
        words: The result of ``expand_key``, also for decryption.
        blocks: Blocks per call.
    """

    def __init__(self, words: Words, blocks: int) -> None:
        self.blocks = blocks
        self._size = BLOCK_BYTES * blocks
        self._row_bits = 8 * BLOCK_WORDS * blocks
        self._row_0 = (1 << self._row_bits) - 1
        self._rows_0_and_1 = (1 << 2 * self._row_bits) - 1
        self._high_bits = int.from_bytes(b"\x80" * self._size, "little")
        self._shift_rows = _run_picker(_SHIFT_ROWS, blocks)
        self._inv_shift_rows = _run_picker(_INV_SHIFT_ROWS, blocks)
        # Every byte of this state is its own place in the block. Translating it with a round key
        # as the table gives the state of blocks that all hold the round key.
        places = b"".join([bytes([place]) * blocks for place in _PLACES])
        schedule = struct.pack(f">{len(words)}I", *words)
        self._round_keys = [
            int.from_bytes(
                places.translate(schedule[start : start + BLOCK_BYTES].ljust(len(SBOX), b"\0")),
                "little",
            )
            for start in range(0, len(schedule), BLOCK_BYTES)
        ]

    def encrypt(self, data: bytes) -> bytes:
        """Encrypt ``16 * blocks`` bytes, every block on its own, FIPS 197 section 5.1."""
        first, *middle, last = self._round_keys
        state = _load(data) ^ first
        for round_key in middle:
            state = self._mix_columns(self._substitute(state, SBOX, self._shift_rows)) ^ round_key
        return self._store(self._substitute(state, SBOX, self._shift_rows) ^ last)

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt ``16 * blocks`` bytes, every block on its own, FIPS 197 section 5.3."""
        first, *middle, last = self._round_keys
        state = _load(data) ^ last
        for round_key in reversed(middle):
            state = self._inv_mix_columns(
                self._substitute(state, _INVERSE_SBOX, self._inv_shift_rows) ^ round_key
            )
        return self._store(self._substitute(state, _INVERSE_SBOX, self._inv_shift_rows) ^ first)

    def _substitute(
        self, state: int, sbox: bytes, shift_rows: Callable[[bytes], Iterable[bytes]]
    ) -> int:
        """SubBytes and ShiftRows, or both inverse ones. Their order makes no difference."""
        runs = shift_rows(state.to_bytes(self._size, "little"))
        return int.from_bytes(b"".join(runs).translate(sbox), "little")

    def _mix_columns(self, state: int) -> int:
        """MixColumns, FIPS 197 section 5.1.3.

        Row ``r`` becomes ``2 * (s[r] + s[r + 1]) + s[r + 1] + s[r + 2] + s[r + 3]``, where rows
        count modulo 4.
        """
        bits = self._row_bits
        # Row r of this is s[r] + s[r + 1].
        pairs = state ^ (state >> bits | (state & self._row_0) << 3 * bits)
        return (
            double_each_byte(pairs, self._high_bits)
            ^ state
            ^ pairs
            ^ (pairs >> 2 * bits | (pairs & self._rows_0_and_1) << 2 * bits)
        )

    def _inv_mix_columns(self, state: int) -> int:
        """InvMixColumns, FIPS 197 section 5.3.3.

        Its matrix is the one of MixColumns times one that starts with ``05 00 04 00``. So row
        ``r`` gets ``4 * (s[r] + s[r + 2])`` added, and MixColumns does the rest.
        """
        two_rows = 2 * self._row_bits
        times_1 = (state ^ state >> two_rows) & self._rows_0_and_1
        times_2 = double_each_byte(times_1, self._high_bits)
        times_4 = double_each_byte(times_2, self._high_bits)
        return self._mix_columns(state ^ times_4 ^ times_4 << two_rows)

    def _store(self, state: int) -> bytes:
        runs = state.to_bytes(self._size, "little")
        data = bytearray(self._size)
        for index, place in enumerate(_PLACES):
            data[place::BLOCK_BYTES] = runs[index * self.blocks : (index + 1) * self.blocks]
        return bytes(data)


def _load(data: bytes) -> int:
    return int.from_bytes(b"".join(_sorted_by_place(data)), "little")


def _run_picker(
    order: Iterable[Tuple[int, int]], blocks: int
) -> Callable[[bytes], Iterable[bytes]]:
    """Return a function that cuts a state into the given stretches of runs, in that order."""
    return itemgetter(*[slice(start * blocks, end * blocks) for start, end in order])
