"""Chooses between batches and the table rounds.

Blocks that don't depend on each other go through ``Batch``, up to ``LARGEST_BATCH`` at a time.
Fewer than ``SMALLEST_BATCH`` and the chained modes go through the tables.
"""

import sys
from functools import cached_property
from io import BytesIO
from typing import Callable, Dict, Iterator, Optional

from ._batch import Batch
from ._rounds import (
    CBC_ENCRYPT,
    CTR_KEYSTREAM,
    DECRYPT_BLOCK,
    ENCRYPT_BLOCK,
    IGE_DECRYPT,
    IGE_ENCRYPT,
    OFB_KEYSTREAM,
)
from ._schedule import BLOCK_BYTES, BLOCK_WORDS, Key, Words, expand_key, invert_schedule

# Twice as many blocks are 2 to 3 percent faster in a long message. But preparing for them takes a
# quarter of the time of a single call with 16 KB, and twice the memory.
LARGEST_BATCH = 512
PART_BYTES = BLOCK_BYTES * LARGEST_BATCH

# A batch has to be prepared for its number of blocks. With that, 4 blocks take about as long as
# with the tables, and 3 take longer. Once it is prepared, 4 blocks take two thirds of that. PyPy
# compiles the table rounds to machine code, which beats every batch.
SMALLEST_BATCH = sys.maxsize if sys.implementation.name == "pypy" else 4

COUNTER_LIMIT = 1 << 8 * BLOCK_BYTES

# CFB decryption needs a register of 16 bytes for every segment, which may be a single byte. This
# many segments at a time keep the memory in bounds and fill the largest batch.
_CFB_WINDOW = LARGEST_BATCH

# Blocks that all hold 1, and blocks that count up from 0. A shift to the right drops the last ones.
_ONES = int.from_bytes((1).to_bytes(BLOCK_BYTES, "big") * LARGEST_BATCH, "big")
_STEPS = int.from_bytes(
    b"".join([step.to_bytes(BLOCK_BYTES, "big") for step in range(LARGEST_BATCH)]), "big"
)


def parts(data: bytes) -> Iterator[bytes]:
    """Cut data into stretches of one full batch each. The last one can be shorter.

    A mode that takes all of a big message at once needs four to ten times its size in memory. CBC
    encryption and the new CTR and OFB skip this for a message of one part, because it takes up to
    7 percent of the time of a single block.
    """
    for start in range(0, len(data), PART_BYTES):
        yield data[start : start + PART_BYTES]


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR two byte strings of the same length."""
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).to_bytes(len(left), "big")


class Engine:
    """AES with one key, for any number of blocks.

    The methods take and return whole blocks as ``bytes`` and leave checking to the caller. The
    largest batch and the last smaller one stay prepared, which takes up to 300 KB for AES-256.
    """

    _smaller_batch: Optional[Batch] = None

    def __init__(self, key: Key) -> None:
        self._words = expand_key(key)
        self._rounds = len(self._words) // BLOCK_WORDS - 1

    def __getstate__(self) -> Dict[str, object]:
        """Leave out what a copy can prepare again. It is big, and another version may differ."""
        return {"_words": self._words, "_rounds": self._rounds}

    @cached_property
    def _inverse_words(self) -> Words:
        return invert_schedule(self._words)

    @cached_property
    def _largest_batch(self) -> Batch:
        return Batch(self._words, LARGEST_BATCH)

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt one block with the tables."""
        return ENCRYPT_BLOCK[self._rounds](block, self._words)

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt one block with the tables."""
        return DECRYPT_BLOCK[self._rounds](block, self._inverse_words)

    def encrypt_blocks(self, data: bytes) -> bytes:
        """Encrypt any number of blocks, each on its own."""
        return self._in_batches(data, Batch.encrypt, self.encrypt_block)

    def decrypt_blocks(self, data: bytes) -> bytes:
        """Decrypt any number of blocks, each on its own."""
        return self._in_batches(data, Batch.decrypt, self.decrypt_block)

    def cbc_encrypt(self, data: bytes, iv: bytes) -> bytes:
        """Encrypt in CBC mode. The last block of the result is the next ``iv``."""
        if len(data) <= PART_BYTES:
            return CBC_ENCRYPT[self._rounds](data, self._words, iv)
        output = BytesIO()
        for part in parts(data):
            ciphertext = CBC_ENCRYPT[self._rounds](part, self._words, iv)
            output.write(ciphertext)
            iv = ciphertext[-BLOCK_BYTES:]
        return output.getvalue()

    def cbc_decrypt(self, data: bytes, iv: bytes) -> bytes:
        """Decrypt in CBC mode. The last block of ``iv + data`` is the next ``iv``."""
        output = BytesIO()
        for part in parts(data):
            output.write(xor_bytes(self.decrypt_blocks(part), (iv + part)[: len(part)]))
            iv = part[-BLOCK_BYTES:]
        return output.getvalue()

    def cfb_encrypt(self, data: bytes, register: bytes, segment_bytes: int) -> bytes:
        """Encrypt whole segments in CFB mode, SP 800-38A section 6.3.

        ``register`` is the input block of the first segment. The last 16 bytes of ``register`` and
        the result are the next one.
        """
        # A list of segments would take 100 bytes and more for each, which may be a single byte.
        ciphertext = bytearray()
        for start in range(0, len(data), segment_bytes):
            segment = xor_bytes(
                data[start : start + segment_bytes], self.encrypt_block(register)[:segment_bytes]
            )
            register = register[segment_bytes:] + segment
            ciphertext += segment
        return bytes(ciphertext)

    def cfb_decrypt(self, data: bytes, register: bytes, segment_bytes: int) -> bytes:
        """Decrypt whole segments in CFB mode, SP 800-38A section 6.3.

        The last 16 bytes of ``register + data`` are the next register.
        """
        # Every input block is a stretch of the register followed by the ciphertext. They are known
        # in advance, so the cipher can take many of them in one call.
        history = register + data
        plaintext = []
        for window in range(0, len(data), segment_bytes * _CFB_WINDOW):
            segments = data[window : window + segment_bytes * _CFB_WINDOW]
            registers = [
                history[start : start + BLOCK_BYTES]
                for start in range(window, window + len(segments), segment_bytes)
            ]
            encrypted = self.encrypt_blocks(b"".join(registers))
            keystream = b"".join(
                [
                    encrypted[start : start + segment_bytes]
                    for start in range(0, len(encrypted), BLOCK_BYTES)
                ]
            )
            plaintext.append(xor_bytes(segments, keystream))
        return b"".join(plaintext)

    def ige_encrypt(self, data: bytes, iv: bytes) -> bytes:
        """Encrypt in IGE mode. ``iv`` is the ciphertext and the plaintext block before ``data``."""
        return IGE_ENCRYPT[self._rounds](data, self._words, iv)

    def ige_decrypt(self, data: bytes, iv: bytes) -> bytes:
        """Decrypt in IGE mode, with the same ``iv``."""
        return IGE_DECRYPT[self._rounds](data, self._inverse_words, iv)

    def ofb_keystream(self, iv: bytes, blocks: int) -> bytes:
        """Return keystream for OFB mode. Its last block is the next ``iv``."""
        return OFB_KEYSTREAM[self._rounds](iv, self._words, blocks)

    def ctr_crypt(self, data: bytes, start: int) -> bytes:
        """Encrypt or decrypt data of any length in CTR mode. ``start`` is the first counter."""
        output = BytesIO()
        for part in parts(data):
            keystream = self.ctr_keystream(start, (len(part) + BLOCK_BYTES - 1) // BLOCK_BYTES)
            output.write(xor_bytes(part, keystream[: len(part)]))
            start = (start + LARGEST_BATCH) % COUNTER_LIMIT
        return output.getvalue()

    def ctr_keystream(self, start: int, blocks: int) -> bytes:
        """Encrypt the counter blocks ``start``, ``start + 1`` and so on, modulo 2**128."""
        keystream = []
        while blocks >= SMALLEST_BATCH:
            batch = self._batch(min(blocks, LARGEST_BATCH))
            keystream.append(batch.encrypt(_counter_blocks(start, batch.blocks)))
            start = (start + batch.blocks) % COUNTER_LIMIT
            blocks -= batch.blocks
        if blocks > 0:
            keystream.append(CTR_KEYSTREAM[self._rounds](start, self._words, blocks))
        return b"".join(keystream)

    def _in_batches(
        self,
        data: bytes,
        run_batch: Callable[[Batch, bytes], bytes],
        run_block: Callable[[bytes], bytes],
    ) -> bytes:
        output = []
        for part in parts(data):
            blocks = len(part) // BLOCK_BYTES
            if blocks < SMALLEST_BATCH:
                output += [
                    run_block(part[offset : offset + BLOCK_BYTES])
                    for offset in range(0, len(part), BLOCK_BYTES)
                ]
            else:
                output.append(run_batch(self._batch(blocks), part))
        return b"".join(output)

    def _batch(self, blocks: int) -> Batch:
        if blocks == LARGEST_BATCH:
            return self._largest_batch
        # Another thread can replace the attribute at any time, so this returns its own batch.
        batch = self._smaller_batch
        if batch is None or batch.blocks != blocks:
            batch = self._smaller_batch = Batch(self._words, blocks)
        return batch


class KeystreamMode:
    """A mode that XORs data with keystream and keeps what a call leaves over for the next one.

    A subclass appends ``blocks`` blocks of keystream to ``_keystream`` in ``_add_keystream``.
    """

    _keystream = b""

    def _xor_keystream(self, data: bytes) -> bytes:
        missing = len(data) - len(self._keystream)
        if missing > 0:
            self._add_keystream((missing + BLOCK_BYTES - 1) // BLOCK_BYTES)
        output = xor_bytes(data, self._keystream[: len(data)])
        self._keystream = self._keystream[len(data) :]
        return output

    def _add_keystream(self, blocks: int) -> None:
        raise NotImplementedError


def _counter_blocks(start: int, blocks: int) -> bytes:
    """Pack the counters ``start``, ``start + 1`` and so on, modulo 2**128, into blocks.

    One multiplication and one addition fill the whole batch. Packing the counters one by one
    makes CTR 5 to 9 percent slower.
    """
    unused_bits = 8 * BLOCK_BYTES * (LARGEST_BATCH - blocks)
    ones = _ONES >> unused_bits
    counters = start * ones + (_STEPS >> unused_bits)
    wrapped = start + blocks - COUNTER_LIMIT
    if wrapped > 0:
        # Each counter past 2**128 has carried a one into the block before it. Take those back.
        counters -= (ones % COUNTER_LIMIT**wrapped) * COUNTER_LIMIT
    return counters.to_bytes(BLOCK_BYTES * blocks, "big")
