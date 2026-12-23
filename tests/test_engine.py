from typing import List

import pytest

from pyaesng import _engine
from pyaesng._bitslice import Bitslice
from pyaesng._engine import _PADDED_FROM, LANES, Engine
from pyaesng._schedule import BLOCK_BYTES, Words, invert_schedule
from support import COUNTER_LIMIT, KEY_SIZES, reference_ctr, reference_ecb, seeded_bytes

# One block too few for a padded batch and just enough, alone and behind a full batch.
TAILS = (_PADDED_FROM - 1, _PADDED_FROM, 64 + _PADDED_FROM - 1, 64 + _PADDED_FROM)
BLOCK_COUNTS = (0, 1, 63, 64, 65, 255, 256, 257, 1023, 1024, 1025, 3000, *TAILS)
# More than _PADDED_FROM and less than the smallest batch, so all of them are padded.
PADDED_BLOCKS = 40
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


@pytest.mark.parametrize("wrapped", [1, 2, 61, 63])
@pytest.mark.parametrize("blocks", [64, 256, 1024])
def test_a_keystream_wraps_to_zero_inside_a_batch(blocks: int, wrapped: int) -> None:
    key = seeded_bytes(blocks, max(KEY_SIZES))
    start = COUNTER_LIMIT - blocks + wrapped
    counter_blocks = b"".join(
        ((start + index) % COUNTER_LIMIT).to_bytes(BLOCK_BYTES, "big") for index in range(blocks)
    )
    assert Engine(key).ctr_keystream(start, blocks) == reference_ecb(key, counter_blocks)


@pytest.mark.parametrize("before_wrap", [_PADDED_FROM, PADDED_BLOCKS, 63])
def test_a_padded_batch_may_reach_past_the_last_counter(before_wrap: int) -> None:
    key = seeded_bytes(before_wrap, max(KEY_SIZES))
    start = COUNTER_LIMIT - before_wrap
    expected = reference_ctr(
        key, start.to_bytes(BLOCK_BYTES, "big"), bytes(BLOCK_BYTES * PADDED_BLOCKS)
    )
    assert Engine(key).ctr_keystream(start, PADDED_BLOCKS) == expected


@pytest.mark.skipif(not LANES, reason="PyPy uses the tables for everything")
def test_bitslice_objects_are_built_when_first_needed_and_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: List[int] = []

    def counting_bitslice(words: Words, lanes: int) -> Bitslice:
        built.append(lanes)
        return Bitslice(words, lanes)

    monkeypatch.setattr(_engine, "Bitslice", counting_bitslice)
    engine = Engine(seeded_bytes(1, max(KEY_SIZES)))
    engine.encrypt_blocks(bytes(BLOCK_BYTES * (_PADDED_FROM - 1)))
    assert built == []
    engine.encrypt_blocks(bytes(BLOCK_BYTES * _PADDED_FROM))
    assert built == [min(LANES)]
    for lanes in LANES * 2:
        engine.encrypt_blocks(bytes(BLOCK_BYTES * lanes))
        engine.decrypt_blocks(bytes(BLOCK_BYTES * lanes))
        engine.ctr_keystream(0, lanes)
    assert sorted(built) == sorted(LANES)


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
