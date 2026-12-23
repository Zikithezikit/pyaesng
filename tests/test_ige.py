import random
from typing import Callable, List, Sequence, Tuple

import pyaes
import pytest

from pyaesng import (
    InvalidInputError,
    decrypt_ige,
    encrypt_ige,
)
from support import BLOCK_BYTES, KEY_SIZES, random_bytes, seeded_bytes

IV_BYTES = 2 * BLOCK_BYTES
MESSAGES = 300
MAX_BLOCKS = 64
SEED = 20
KEY = seeded_bytes(1, max(KEY_SIZES))
IV = seeded_bytes(2, IV_BYTES)
MESSAGE = seeded_bytes(3, 3 * BLOCK_BYTES)

IGE_FUNCTIONS = [encrypt_ige, decrypt_ige]

# Key, IV, plaintext and ciphertext from sections 4.1 and 4.2 of Ben Laurie, "OpenSSL's
# Implementation of Infinite Garble Extension" (2006). Its text describes the halves of the IV the
# other way round, but the vectors only come out in this order.
PUBLISHED = [
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "1a8519a6557be652e9da8e43da4ef4453cf456b4ca488aa383c79c98b34797cb",
    ),
    (
        "5468697320697320616e20696d706c65",
        "6d656e746174696f6e206f6620494745206d6f646520666f72204f70656e5353",
        "99706487a1cde613bc6de0b6f24b1c7aa448c8b9c3403e3467a8cad89340f53b",
        "4c2e204c6574277320686f70652042656e20676f74206974207269676874210a",
    ),
]


def xor(left: Sequence[int], right: Sequence[int]) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def telethon_ige(
    cipher: Callable[[List[int]], List[int]], data: bytes, last_output: bytes, last_input: bytes
) -> bytes:
    """The loop Telethon falls back to without cryptg, for both directions."""
    output = b""
    for start in range(0, len(data), BLOCK_BYTES):
        block = data[start : start + BLOCK_BYTES]
        last_output = xor(cipher(list(xor(block, last_output))), last_input)
        last_input = block
        output += last_output
    return output


@pytest.mark.parametrize("vector", PUBLISHED)
def test_the_published_vectors(vector: Tuple[str, str, str, str]) -> None:
    key, iv, plaintext, ciphertext = map(bytes.fromhex, vector)
    assert encrypt_ige(plaintext, key, iv) == ciphertext
    assert decrypt_ige(ciphertext, key, iv) == plaintext


def test_ige_matches_telethons_loop_on_pyaes() -> None:
    rng = random.Random(SEED)
    for index in range(MESSAGES):
        key = random_bytes(rng, KEY_SIZES[index % len(KEY_SIZES)])
        iv = random_bytes(rng, IV_BYTES)
        message = random_bytes(rng, BLOCK_BYTES * rng.randrange(MAX_BLOCKS + 1))
        reference = pyaes.AES(key)
        ciphertext = telethon_ige(reference.encrypt, message, iv[:BLOCK_BYTES], iv[BLOCK_BYTES:])
        assert encrypt_ige(message, key, iv) == ciphertext
        assert decrypt_ige(ciphertext, key, iv) == message
        garbage = random_bytes(rng, len(message))
        expected = telethon_ige(reference.decrypt, garbage, iv[BLOCK_BYTES:], iv[:BLOCK_BYTES])
        assert decrypt_ige(garbage, key, iv) == expected


@pytest.mark.parametrize("function", IGE_FUNCTIONS)
def test_an_empty_message_gives_an_empty_result(function: Callable[..., bytes]) -> None:
    assert function(b"", KEY, IV) == b""


@pytest.mark.parametrize("size", [1, BLOCK_BYTES - 1, BLOCK_BYTES + 1, 3 * BLOCK_BYTES - 1])
@pytest.mark.parametrize("function", IGE_FUNCTIONS)
def test_a_partial_block_is_rejected(function: Callable[..., bytes], size: int) -> None:
    with pytest.raises(
        InvalidInputError, match=rf"^data must be a multiple of 16 bytes for IGE, not {size}\."
    ):
        function(bytes(size), KEY, IV)


@pytest.mark.parametrize("function", IGE_FUNCTIONS)
def test_the_arguments_can_be_named_data_key_and_iv(function: Callable[..., bytes]) -> None:
    assert function(data=MESSAGE, key=KEY, iv=IV) == function(MESSAGE, KEY, IV)
