"""Input conversion and PKCS#7 padding."""

from contextlib import suppress
from typing import Iterable, TypeVar, Union, cast

from ._schedule import BLOCK_BYTES

__all__ = ["append_PKCS7_padding", "strip_PKCS7_padding", "to_bufferable"]

_Bufferable = Union[bytes, bytearray, memoryview, str]
_Bytes = TypeVar("_Bytes", bytes, bytearray)


def to_bufferable(binary: _Bufferable) -> bytes:
    """Convert input data to ``bytes``.

    Args:
        binary: Any bytes-like object, or a ``str`` with one byte per character.

    Raises:
        ValueError: The ``str`` has a character above 255.
        TypeError: ``binary`` is something else.
    """
    if isinstance(binary, bytes):
        return binary
    if isinstance(binary, str):
        # The UnicodeEncodeError holds the whole text, so the new error must not refer to it.
        with suppress(UnicodeEncodeError):
            return binary.encode("latin-1")
        raise ValueError("bytes must be in range(0, 256)")
    # bytes() alone would also take 5 or [1, 2] and return something for them.
    with suppress(TypeError):
        return bytes(memoryview(binary))
    # pyaes takes any iterable of single characters, such as a list of them.
    return bytes([ord(character) for character in cast("Iterable[str]", binary)])


def append_PKCS7_padding(data: _Bytes) -> _Bytes:
    """Pad data to whole blocks, RFC 5652 section 6.3."""
    pad = BLOCK_BYTES - len(data) % BLOCK_BYTES
    return data + bytes([pad]) * pad


def strip_PKCS7_padding(data: bytes) -> bytes:
    """Remove as many bytes as the last one says, without checking the others, as pyaes does.

    ``pyaesng.unpad`` checks them all.

    Raises:
        ValueError: ``data`` is not whole blocks, or the last byte is not from 1 to 16.
    """
    if len(data) % BLOCK_BYTES:
        raise ValueError("invalid length")
    # pyaes takes 0 and returns nothing at all.
    if not 1 <= data[-1] <= BLOCK_BYTES:
        # Tools that log local variables with a traceback would show the decrypted data.
        del data
        raise ValueError("invalid padding byte")
    return data[: -data[-1]]
