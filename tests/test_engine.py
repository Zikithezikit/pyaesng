import sys
from typing import List, Optional

import pytest

from pyaesng import _engine
from pyaesng._batch import Batch
from pyaesng._engine import LARGEST_BATCH, SMALLEST_BATCH, Engine
from pyaesng._schedule import BLOCK_BYTES, Words, invert_schedule
from support import (
    BATCH_EDGES,
    COUNTER_LIMIT,
    KEY_SIZES,
    reference_ctr,
    reference_ecb,
    seeded_bytes,
)

BLOCK_COUNTS = (*BATCH_EDGES, 2, 7, 100, 3000)
DATA = seeded_bytes(0, BLOCK_BYTES * max(BLOCK_COUNTS))
CFB_BYTES = 500
# Bytes of memory for every byte of data. One object for every segment would take twice as much.
MAX_CFB_MEMORY = 50


@pytest.mark.parametrize("blocks", BLOCK_COUNTS)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_encrypt_and_decrypt_blocks_match_cryptography(key_size: int, blocks: int) -> None:
    key = seeded_bytes(key_size, key_size)
    plaintext = DATA[: BLOCK_BYTES * blocks]
    ciphertext = reference_ecb(key, plaintext)
    assert Engine(key).encrypt_blocks(plaintext) == ciphertext
    assert Engine(key).decrypt_blocks(ciphertext) == plaintext


@pytest.mark.parametrize("blocks", BLOCK_COUNTS)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_ctr_keystream_matches_cryptography(key_size: int, blocks: int) -> None:
    key = seeded_bytes(key_size, key_size)
    start = seeded_bytes(blocks, BLOCK_BYTES)
    expected = reference_ctr(key, start, bytes(BLOCK_BYTES * blocks))
    assert Engine(key).ctr_keystream(int.from_bytes(start, "big"), blocks) == expected


@pytest.mark.parametrize("wrapped", [1, 2, 3])
@pytest.mark.parametrize("blocks", [4, 5, 64, 1024, 1025, 1028])
def test_a_keystream_wraps_to_zero_inside_a_batch(blocks: int, wrapped: int) -> None:
    key = seeded_bytes(blocks, max(KEY_SIZES))
    start = COUNTER_LIMIT - blocks + wrapped
    counter_blocks = b"".join(
        ((start + index) % COUNTER_LIMIT).to_bytes(BLOCK_BYTES, "big") for index in range(blocks)
    )
    assert Engine(key).ctr_keystream(start, blocks) == reference_ecb(key, counter_blocks)


@pytest.mark.skipif(sys.implementation.name == "pypy", reason="PyPy uses only the tables")
def test_the_largest_batch_and_the_last_smaller_one_are_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prepared: List[int] = []

    class CountedBatch(Batch):
        def __init__(self, words: Words, blocks: int) -> None:
            prepared.append(blocks)
            super().__init__(words, blocks)

    monkeypatch.setattr(_engine, "Batch", CountedBatch)
    engine = Engine(seeded_bytes(1, max(KEY_SIZES)))
    engine.encrypt_blocks(DATA[: BLOCK_BYTES * (SMALLEST_BATCH - 1)])
    assert prepared == []
    for blocks in (SMALLEST_BATCH, SMALLEST_BATCH, 2 * LARGEST_BATCH + SMALLEST_BATCH):
        engine.encrypt_blocks(DATA[: BLOCK_BYTES * blocks])
        engine.ctr_keystream(0, blocks)
    assert prepared == [SMALLEST_BATCH, LARGEST_BATCH]
    engine.ctr_keystream(0, SMALLEST_BATCH + 1)
    engine.ctr_keystream(0, SMALLEST_BATCH)
    assert prepared == [SMALLEST_BATCH, LARGEST_BATCH, SMALLEST_BATCH + 1, SMALLEST_BATCH]


def test_another_thread_may_replace_the_smaller_batch_at_any_time() -> None:
    class SharedEngine(Engine):
        """Whenever this looks at its smaller batch, another thread has just replaced it."""

        @property
        def _smaller_batch(self) -> Optional[Batch]:
            return Batch(self._words, SMALLEST_BATCH + 1)

        @_smaller_batch.setter
        def _smaller_batch(self, batch: Optional[Batch]) -> None:
            pass

    key, plaintext = DATA[: max(KEY_SIZES)], DATA[: BLOCK_BYTES * SMALLEST_BATCH]
    ciphertext = reference_ecb(key, plaintext)
    assert SharedEngine(key).encrypt_blocks(plaintext) == ciphertext
    assert SharedEngine(key).decrypt_blocks(ciphertext) == plaintext


def test_the_inverse_schedule_is_computed_once(monkeypatch: pytest.MonkeyPatch) -> None:
    inverted: List[Words] = []

    def counting_invert_schedule(words: Words) -> Words:
        inverted.append(words)
        return invert_schedule(words)

    monkeypatch.setattr(_engine, "invert_schedule", counting_invert_schedule)
    engine = Engine(seeded_bytes(1, max(KEY_SIZES)))
    engine.encrypt_block(bytes(BLOCK_BYTES))
    assert inverted == []
    engine.decrypt_block(bytes(BLOCK_BYTES))
    engine.decrypt_block(bytes(BLOCK_BYTES))
    assert len(inverted) == 1


def test_cfb_with_one_byte_segments_takes_little_memory() -> None:
    tracemalloc = pytest.importorskip("tracemalloc", reason="PyPy doesn't have it")
    engine = Engine(DATA[:BLOCK_BYTES])
    tracemalloc.start()
    try:
        engine.cfb_encrypt(DATA[:CFB_BYTES], DATA[:BLOCK_BYTES], segment_bytes=1)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < MAX_CFB_MEMORY * CFB_BYTES
