from typing import List

import pytest

from pyaesng._batch import Batch
from pyaesng._rounds import DECRYPT_BLOCK, ENCRYPT_BLOCK
from pyaesng._schedule import (
    BLOCK_BYTES,
    BLOCK_WORDS,
    ROUNDS,
    WORD_BYTES,
    expand_key,
    invert_schedule,
)
from support import KEY_SIZES, reference_ecb, seeded_bytes

BLOCK_COUNTS = (*range(1, 34), 100, 255, 256, 511, 512, 1024)
BYTE_VALUES = 256


def split_blocks(data: bytes) -> List[bytes]:
    return [data[start : start + BLOCK_BYTES] for start in range(0, len(data), BLOCK_BYTES)]


@pytest.mark.parametrize("blocks", BLOCK_COUNTS)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_random_blocks_match_cryptography_in_both_directions(key_size: int, blocks: int) -> None:
    key = seeded_bytes(key_size, key_size)
    plaintext = seeded_bytes(blocks, BLOCK_BYTES * blocks)
    ciphertext = reference_ecb(key, plaintext)
    batch = Batch(expand_key(key), blocks)
    assert batch.encrypt(plaintext) == ciphertext
    assert batch.decrypt(ciphertext) == plaintext


@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_every_sbox_input_matches_the_table_version(key_size: int) -> None:
    key = seeded_bytes(key_size, key_size)
    words = expand_key(key)
    # Block v holds v in every byte after the first AddRoundKey.
    plaintext = b"".join(
        bytes(value ^ key_byte for key_byte in key[:BLOCK_BYTES]) for value in range(BYTE_VALUES)
    )
    expected = b"".join(
        ENCRYPT_BLOCK[ROUNDS[key_size]](block, words) for block in split_blocks(plaintext)
    )
    assert Batch(words, BYTE_VALUES).encrypt(plaintext) == expected


@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_every_inverse_sbox_input_matches_the_table_version(key_size: int) -> None:
    words = expand_key(seeded_bytes(key_size, key_size))
    last_round_key = b"".join(word.to_bytes(WORD_BYTES, "big") for word in words[-BLOCK_WORDS:])
    # Block v holds v in every byte when it reaches the first InvSubBytes.
    ciphertext = b"".join(
        bytes(value ^ key_byte for key_byte in last_round_key) for value in range(BYTE_VALUES)
    )
    decryption_words = invert_schedule(words)
    expected = b"".join(
        DECRYPT_BLOCK[ROUNDS[key_size]](block, decryption_words)
        for block in split_blocks(ciphertext)
    )
    assert Batch(words, BYTE_VALUES).decrypt(ciphertext) == expected


@pytest.mark.parametrize("blocks", [2, 5, 64, 512])
def test_a_block_gives_the_same_output_at_every_place_of_the_batch(blocks: int) -> None:
    key = seeded_bytes(blocks, max(KEY_SIZES))
    block = seeded_bytes(blocks + 1, BLOCK_BYTES)
    ciphertext = reference_ecb(key, block)
    batch = Batch(expand_key(key), blocks)
    assert batch.encrypt(block * blocks) == ciphertext * blocks
    assert batch.decrypt(ciphertext * blocks) == block * blocks
