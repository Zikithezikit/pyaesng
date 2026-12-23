from typing import Any

import pyaes
import pytest

from pyaesng.util import append_PKCS7_padding, strip_PKCS7_padding, to_bufferable
from support import BLOCK_BYTES


@pytest.mark.parametrize("length", range(2 * BLOCK_BYTES + 1))
def test_padding_fills_up_to_the_next_block_and_strips_off_again(length: int) -> None:
    data = bytes(range(length))
    pad = BLOCK_BYTES - length % BLOCK_BYTES
    padded = append_PKCS7_padding(data)
    assert padded == data + bytes([pad]) * pad
    assert strip_PKCS7_padding(padded) == data


def test_padding_of_a_bytearray_is_a_bytearray_as_in_pyaes() -> None:
    padded = append_PKCS7_padding(bytearray(b"abc"))
    assert padded == pyaes.util.append_PKCS7_padding(bytearray(b"abc"))
    assert type(padded) is bytearray


@pytest.mark.parametrize(
    "block",
    [bytes(16), b"\xf0" * 16, b"a" * 15 + b"\x11" * 17, b"\xff" * 256],
    ids=["zero", "above-16", "17", "255"],
)
def test_strip_rejects_a_bad_padding_byte(block: bytes) -> None:
    with pytest.raises(ValueError, match="invalid padding byte"):
        strip_PKCS7_padding(block)


@pytest.mark.parametrize(
    "block",
    [b"a" * 14 + b"\x01\x02", b"\x10" * 7 + b"\x11" + b"\x10" * 8],
    ids=["last-two-differ", "one-byte-in-the-middle-differs"],
)
def test_strip_looks_at_the_last_byte_only_as_pyaes_does(block: bytes) -> None:
    assert strip_PKCS7_padding(block) == pyaes.util.strip_PKCS7_padding(block)


@pytest.mark.parametrize("length", [15, 17])
def test_strip_rejects_data_that_is_not_whole_blocks(length: int) -> None:
    with pytest.raises(ValueError, match="invalid length"):
        strip_PKCS7_padding(b"\x01" * length)


def test_strip_takes_a_list_of_byte_values() -> None:
    data: Any = [7] * 15 + [1]
    assert list(strip_PKCS7_padding(data)) == [7] * 15


def test_strip_of_nothing_is_an_index_error_as_in_pyaes() -> None:
    with pytest.raises(IndexError):
        strip_PKCS7_padding(b"")


@pytest.mark.parametrize("data", ["a" * 15 + "\x01", 16], ids=["str", "int"])
def test_strip_of_the_wrong_type_is_a_type_error(data: Any) -> None:
    with pytest.raises(TypeError):
        strip_PKCS7_padding(data)


@pytest.mark.parametrize("data", ["abc", 3], ids=["str", "int"])
def test_append_to_the_wrong_type_is_a_type_error(data: Any) -> None:
    with pytest.raises(TypeError):
        append_PKCS7_padding(data)


def test_to_bufferable_keeps_bytes() -> None:
    assert to_bufferable(b"\x00\xff") == b"\x00\xff"


def test_to_bufferable_reads_a_str_as_latin_1() -> None:
    assert to_bufferable("ab\x80\xff") == b"ab\x80\xff"


def test_to_bufferable_refuses_a_character_above_255() -> None:
    with pytest.raises(ValueError, match=r"^bytes must be in range\(0, 256\)$") as error:
        to_bufferable("secret \u20ac")
    assert error.value.__context__ is None


@pytest.mark.parametrize("data", [list("ab\xff"), tuple("ab\xff"), iter("ab\xff")])
def test_to_bufferable_takes_characters_from_any_iterable(data: Any) -> None:
    assert to_bufferable(data) == b"ab\xff"


@pytest.mark.parametrize("data", [[1, 2], 5], ids=["list", "int"])
def test_to_bufferable_of_the_wrong_type_is_a_type_error(data: Any) -> None:
    with pytest.raises(TypeError):
        to_bufferable(data)
