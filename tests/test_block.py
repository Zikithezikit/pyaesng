from pathlib import Path

import pytest

import generate_rounds
from pyaesng import _rounds
from pyaesng._rounds import CBC_ENCRYPT, CTR_KEYSTREAM, DECRYPT_BLOCK, ENCRYPT_BLOCK, OFB_KEYSTREAM
from pyaesng._schedule import BLOCK_BYTES, ROUNDS, expand_key, invert_schedule
from support import COUNTER_LIMIT, KEY_SIZES, seeded_bytes

MAX_BLOCKS = 5
IV = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")

# FIPS 197 appendix C.
PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
APPENDIX_C = [
    (
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"),
    ),
    (
        bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617"),
        bytes.fromhex("dda97ca4864cdfe06eaf70a0ec0d7191"),
    ),
    (
        bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        bytes.fromhex("8ea2b7ca516745bfeafc49904b496089"),
    ),
]


@pytest.mark.parametrize(("key", "ciphertext"), APPENDIX_C)
def test_the_fips_197_example_encrypts_and_decrypts_back(key: bytes, ciphertext: bytes) -> None:
    words = expand_key(key)
    rounds = ROUNDS[len(key)]
    assert ENCRYPT_BLOCK[rounds](PLAINTEXT, words) == ciphertext
    assert DECRYPT_BLOCK[rounds](ciphertext, invert_schedule(words)) == PLAINTEXT


@pytest.mark.parametrize("blocks", range(MAX_BLOCKS + 1))
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_cbc_encrypt_matches_a_loop_over_encrypt_block(key_size: int, blocks: int) -> None:
    words = expand_key(seeded_bytes(key_size, key_size))
    encrypt_block = ENCRYPT_BLOCK[ROUNDS[key_size]]
    data = seeded_bytes(blocks, BLOCK_BYTES * MAX_BLOCKS)[: BLOCK_BYTES * blocks]
    expected = b""
    previous = IV
    for start in range(0, len(data), BLOCK_BYTES):
        block = bytes(a ^ b for a, b in zip(data[start : start + BLOCK_BYTES], previous))
        previous = encrypt_block(block, words)
        expected += previous
    assert CBC_ENCRYPT[ROUNDS[key_size]](data, words, IV) == expected


@pytest.mark.parametrize("blocks", range(MAX_BLOCKS + 1))
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_ofb_keystream_matches_a_loop_over_encrypt_block(key_size: int, blocks: int) -> None:
    words = expand_key(seeded_bytes(key_size, key_size))
    encrypt_block = ENCRYPT_BLOCK[ROUNDS[key_size]]
    expected = b""
    block = IV
    for _ in range(blocks):
        block = encrypt_block(block, words)
        expected += block
    assert OFB_KEYSTREAM[ROUNDS[key_size]](IV, words, blocks) == expected


@pytest.mark.parametrize("start", [0, 1, COUNTER_LIMIT - 2])
@pytest.mark.parametrize("blocks", range(MAX_BLOCKS + 1))
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_ctr_keystream_matches_a_loop_over_encrypt_block_and_wraps(
    key_size: int, blocks: int, start: int
) -> None:
    words = expand_key(seeded_bytes(key_size, key_size))
    encrypt_block = ENCRYPT_BLOCK[ROUNDS[key_size]]
    expected = b"".join(
        encrypt_block(((start + index) % COUNTER_LIMIT).to_bytes(BLOCK_BYTES, "big"), words)
        for index in range(blocks)
    )
    assert CTR_KEYSTREAM[ROUNDS[key_size]](start, words, blocks) == expected


def test_the_generator_reproduces_the_committed_rounds_module() -> None:
    assert generate_rounds.render() == Path(_rounds.__file__).read_text(encoding="utf-8")
