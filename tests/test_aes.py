from array import array
from typing import Any, Callable, Sequence

import pytest

from pyaesng import AES
from support import KEY

# FIPS 197 appendix C.1, whose key is KEY.
PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
CIPHERTEXT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
DIRECTIONS = [("encrypt", PLAINTEXT, CIPHERTEXT), ("decrypt", CIPHERTEXT, PLAINTEXT)]


def two_byte_items(block: bytes) -> Sequence[int]:
    return array("H", list(block))


@pytest.mark.parametrize(("method", "block", "expected"), DIRECTIONS)
def test_aes_returns_a_new_list_each_time(method: str, block: bytes, expected: bytes) -> None:
    run = getattr(AES(KEY), method)
    first = run(block)
    first[0] ^= 1
    second = run(block)
    assert second == list(expected)
    assert second is not first


@pytest.mark.parametrize("convert", [bytes, list, tuple, bytearray, two_byte_items])
@pytest.mark.parametrize(("method", "block", "expected"), DIRECTIONS)
def test_aes_takes_any_sequence_of_byte_values(
    method: str, block: bytes, expected: bytes, convert: Callable[[bytes], Sequence[int]]
) -> None:
    assert getattr(AES(KEY), method)(convert(block)) == list(expected)


@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
def test_aes_rejects_a_15_byte_block(method: str) -> None:
    with pytest.raises(ValueError, match=r"^wrong block length$"):
        getattr(AES(KEY), method)(bytes(15))


@pytest.mark.parametrize("value", [256, -1])
def test_aes_rejects_a_value_that_is_not_a_byte(value: int) -> None:
    with pytest.raises(ValueError, match="range"):
        AES(KEY).encrypt([value] * 16)


def test_aes_rejects_a_number() -> None:
    aes: Any = AES(KEY)
    with pytest.raises(TypeError):
        aes.encrypt(16)
