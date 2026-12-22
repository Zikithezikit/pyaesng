from typing import List

import pytest

from pyaesng._bitslice import Bitslice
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

LANE_COUNTS = (8, 64, 256, 1024)
BYTE_VALUES = 256


def split_blocks(data: bytes) -> List[bytes]:
    return [data[start : start + BLOCK_BYTES] for start in range(0, len(data), BLOCK_BYTES)]


@pytest.mark.parametrize("lanes", LANE_COUNTS)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_random_blocks_match_cryptography_in_both_directions(key_size: int, lanes: int) -> None:
    key = seeded_bytes(key_size, key_size)
    plaintext = seeded_bytes(lanes, BLOCK_BYTES * lanes)
    ciphertext = reference_ecb(key, plaintext)
    bitslice = Bitslice(expand_key(key), lanes)
    assert bitslice.encrypt(plaintext) == ciphertext
    assert bitslice.decrypt(ciphertext) == plaintext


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
    assert Bitslice(words, BYTE_VALUES).encrypt(plaintext) == expected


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
    assert Bitslice(words, BYTE_VALUES).decrypt(ciphertext) == expected


@pytest.mark.parametrize("lanes", LANE_COUNTS)
def test_a_block_gives_the_same_output_in_every_lane(lanes: int) -> None:
    key = seeded_bytes(lanes, max(KEY_SIZES))
    block = seeded_bytes(lanes + 1, BLOCK_BYTES)
    ciphertext = reference_ecb(key, block)
    bitslice = Bitslice(expand_key(key), lanes)
    assert bitslice.encrypt(block * lanes) == ciphertext * lanes
    assert bitslice.decrypt(ciphertext * lanes) == block * lanes
