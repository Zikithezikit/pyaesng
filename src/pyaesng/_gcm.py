"""AES-GCM, authenticated encryption, NIST SP 800-38D."""

import os
from functools import cached_property
from typing import List, Optional

from ._checks import (
    DECODE_TEXT,
    ENCODE_TEXT,
    Buffer,
    checked_bytes,
    checked_int,
    checked_random_key,
)
from ._cipher import Cipher
from ._engine import xor_bytes
from ._errors import InvalidInputError, InvalidTag
from ._schedule import BLOCK_BYTES, ROUNDS

_KEY_BITS = [8 * size for size in ROUNDS]
_DEFAULT_KEY_BYTES = max(ROUNDS)
_TAG_BYTES = BLOCK_BYTES
_LENGTH_BYTES = 8

# The nonce size that needs no hashing, section 7.1 step 2.
_USUAL_NONCE_BYTES = 12
# The sizes cryptography takes. SP 800-38D also allows shorter ones, which soon repeat.
_MIN_NONCE_BYTES = 8
_MAX_NONCE_BYTES = 128

# GCM counts in the last 32 bits of the block only, section 6.2.
_COUNTER_BITS = 32
_COUNTER_LIMIT = 1 << _COUNTER_BITS

# Section 5.2.1.1 allows 2**39 - 256 bits. After 2**32 blocks the keystream would repeat.
_MAX_DATA_BYTES = (_COUNTER_LIMIT - 2) * BLOCK_BYTES

_WRONG_KEY_OR_DATA = "wrong key, or the data was changed"
_WRONG_TAG = "wrong key, nonce or associated data, or the data was changed"

# R in section 6.3. GCM numbers bits from the left, so multiplying by x shifts to the right.
_REDUCTION = 0xE1 << 8 * (BLOCK_BYTES - 1)

# Building the tables for GHASH takes as long as hashing this much without them.
_BYTES_WITHOUT_TABLES = 2048

# Without tables a block is spread out: an integer with one bit of the block in the lowest bit of
# each byte. A product of two such integers has twice as many bytes.
_BLOCK_BITS = 8 * BLOCK_BYTES
_SPREAD_BITS = 8 * _BLOCK_BITS
_LOWEST_BITS = int.from_bytes(b"\x01" * _BLOCK_BITS, "big")
_LOWEST_BITS_OF_PRODUCT = int.from_bytes(b"\x01" * 2 * _BLOCK_BITS, "big")
_LOWER_HALF = (1 << _SPREAD_BITS) - 1
_ZERO_DIGITS = int.from_bytes(b"0" * _BLOCK_BITS, "big")


class AESGCM(Cipher):
    """AES-GCM with a 16-byte tag.

    ``encrypt``, ``decrypt`` and ``generate_key`` work like those of the class in cryptography. A
    wrong tag raises ``pyaesng.InvalidTag``, which is not the exception of cryptography.

    Never use a nonce twice with one key. Two messages with the same nonce give away the XOR of
    their contents, and enough to forge others.

    Args:
        key: 16, 24 or 32 bytes.

    Raises:
        InvalidKeyError: The key has another size.
    """

    _hashed_bytes = 0

    @staticmethod
    def generate_key(bit_length: int) -> bytes:
        """Return a new random key of 128, 192 or 256 bits.

        Raises:
            InvalidInputError: ``bit_length`` is something else.
        """
        if checked_int(bit_length, "bit_length") not in _KEY_BITS:
            raise InvalidInputError(f"bit_length must be 128, 192 or 256, not {bit_length}")
        return os.urandom(bit_length // 8)

    def encrypt(self, nonce: Buffer, data: Buffer, associated_data: Optional[Buffer]) -> bytes:
        """Encrypt data and add a tag, section 7.1.

        Args:
            nonce: New for every message, 8 to 128 bytes. A random one needs 12 or more, and then a
                key is good for at most 2**32 messages, SP 800-38D sections 8.2 and 8.3.
            data: The plaintext.
            associated_data: What the tag should cover without being encrypted, or ``None``.

        Returns:
            The ciphertext, which is as long as ``data``, and the 16 bytes of the tag.

        Raises:
            InvalidInputError: The nonce has another size, or ``data`` is longer than 2**36 - 32
                bytes, the most GCM can encrypt.
        """
        nonce = _checked_nonce(nonce)
        data = checked_bytes(data, "data", ENCODE_TEXT)
        associated_data = _checked_associated_data(associated_data)
        if len(data) > _MAX_DATA_BYTES:
            raise InvalidInputError(f"data must be at most {_MAX_DATA_BYTES} bytes for AES-GCM")
        ciphertext = self._crypt(nonce, data)
        return ciphertext + self._tag(nonce, associated_data, ciphertext)

    def decrypt(self, nonce: Buffer, data: Buffer, associated_data: Optional[Buffer]) -> bytes:
        """Check the tag, then decrypt, section 7.2.

        Args:
            nonce: The nonce the data was encrypted with.
            data: The ciphertext with the tag, as ``encrypt`` returns them.
            associated_data: What was given to ``encrypt``.

        Raises:
            InvalidTag: The tag is wrong or missing.
            InvalidInputError: The nonce doesn't have 8 to 128 bytes.
        """
        # hmac loads OpenSSL, 2 ms on CPython and 40 on PyPy that nothing else here needs.
        from hmac import compare_digest  # noqa: PLC0415

        nonce = _checked_nonce(nonce)
        data = checked_bytes(data, "data", DECODE_TEXT)
        associated_data = _checked_associated_data(associated_data)
        # Using the name again frees the copy with the tag, which matters for big messages.
        data, tag = data[:-_TAG_BYTES], data[-_TAG_BYTES:]
        # Neither the right tag nor the first counter block gets a name here. Tools that log local
        # variables with a traceback would show them, and both help to forge messages.
        if len(data) > _MAX_DATA_BYTES or not compare_digest(
            tag, self._tag(nonce, associated_data, data)
        ):
            raise InvalidTag(_WRONG_TAG)
        return self._crypt(nonce, data)

    def _first_counter(self, nonce: bytes) -> int:
        """Compute the block J0 of section 7.1, which encrypts the tag."""
        if len(nonce) == _USUAL_NONCE_BYTES:
            return int.from_bytes(nonce, "big") << _COUNTER_BITS | 1
        return self._hash(nonce + _zero_padding(nonce) + bytes(_LENGTH_BYTES) + _bit_length(nonce))

    def _crypt(self, nonce: bytes, data: bytes) -> bytes:
        """XOR data with the keystream, which starts one after the first counter block."""
        first_counter = self._first_counter(nonce)
        start = (first_counter + 1) % _COUNTER_LIMIT
        nonce_bits = first_counter - first_counter % _COUNTER_LIMIT
        # The engine would carry into the nonce, so the counter wraps between two calls.
        before_wrap = BLOCK_BYTES * (_COUNTER_LIMIT - start)
        crypt = self._engine.ctr_crypt
        return crypt(data[:before_wrap], nonce_bits + start) + crypt(data[before_wrap:], nonce_bits)

    def _tag(self, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes:
        return xor_bytes(
            self._engine.encrypt_block(self._first_counter(nonce).to_bytes(BLOCK_BYTES, "big")),
            self._hash(
                b"".join(
                    [
                        associated_data,
                        _zero_padding(associated_data),
                        ciphertext,
                        _zero_padding(ciphertext),
                        _bit_length(associated_data),
                        _bit_length(ciphertext),
                    ]
                )
            ).to_bytes(BLOCK_BYTES, "big"),
        )

    def _hash(self, blocks: bytes) -> int:
        """Compute GHASH, section 6.4."""
        self._hashed_bytes += len(blocks)
        if self._hashed_bytes <= _BYTES_WITHOUT_TABLES:
            digest = 0
            for block in _spread(blocks):
                digest = _multiply_spread(digest ^ block, self._spread_hash_key)
            return _gather(digest)
        t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15 = self._hash_tables
        digest = 0
        for start in range(0, len(blocks), BLOCK_BYTES):
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15 = (
                digest ^ int.from_bytes(blocks[start : start + BLOCK_BYTES], "big")
            ).to_bytes(BLOCK_BYTES, "big")
            # Written out, because a loop over the tables is a third slower.
            digest = (
                t0[b0] ^ t1[b1] ^ t2[b2] ^ t3[b3] ^ t4[b4] ^ t5[b5] ^ t6[b6] ^ t7[b7]
                ^ t8[b8] ^ t9[b9] ^ t10[b10] ^ t11[b11] ^ t12[b12] ^ t13[b13] ^ t14[b14] ^ t15[b15]
            )  # fmt: skip
        return digest

    @cached_property
    def _spread_hash_key(self) -> int:
        return _spread(self._engine.encrypt_block(bytes(BLOCK_BYTES)))[0]

    @cached_property
    def _hash_tables(self) -> List[List[int]]:
        """Products of the hash key: ``tables[i][b]`` is that of a block with ``b`` in byte ``i``.

        They make a multiplication in GF(2^128), section 6.3, sixteen lookups.
        """
        tables = []
        product = int.from_bytes(self._engine.encrypt_block(bytes(BLOCK_BYTES)), "big")
        for _ in range(BLOCK_BYTES):
            bit_products = []
            for _ in range(8):
                bit_products.append(product)
                product = product >> 1 ^ (_REDUCTION if product & 1 else 0)
            table = [0]
            for bit_product in reversed(bit_products):
                table += [bit_product ^ entry for entry in table]
            tables.append(table)
        return tables


def generate_key() -> bytes:
    """Return a new random key of 32 bytes, for AES-256."""
    return os.urandom(_DEFAULT_KEY_BYTES)


def encrypt(data: Buffer, key: Buffer) -> bytes:
    """Encrypt a message so that ``decrypt`` notices any change to it.

    This is AES-GCM with a random nonce. Encrypt at most 2**32 messages with one key, SP 800-38D
    section 8.3.

    Args:
        data: The message, at most 2**36 - 32 bytes.
        key: 16, 24 or 32 random bytes, best from ``generate_key``.

    Returns:
        12 bytes of nonce, the ciphertext, which is as long as ``data``, and 16 bytes of tag.

    Raises:
        InvalidKeyError: The key has another size, or it is hex that has to be decoded first.
        InvalidInputError: ``data`` is longer.
    """
    cipher = AESGCM(checked_random_key(key))
    nonce = os.urandom(_USUAL_NONCE_BYTES)
    return nonce + cipher.encrypt(nonce, data, None)


def decrypt(sealed: Buffer, key: Buffer) -> bytes:
    """Decrypt what ``encrypt`` returned, if nobody changed it.

    Raises:
        InvalidTag: The key is not the right one, or the data was changed.
        InvalidKeyError: The key has another size, or it is hex that has to be decoded first.
    """
    cipher = AESGCM(checked_random_key(key))
    # Whoever sent the data can cause the errors below. Tools that log local variables with a
    # traceback would show the key.
    del key
    sealed = checked_bytes(sealed, "sealed", DECODE_TEXT)
    if len(sealed) < _USUAL_NONCE_BYTES + _TAG_BYTES:
        raise InvalidTag(_WRONG_KEY_OR_DATA)
    try:
        # On Python 3.8 to 3.10 a slice of the bytes would keep one more copy of a big message until
        # the call returns.
        return cipher.decrypt(
            sealed[:_USUAL_NONCE_BYTES], memoryview(sealed)[_USUAL_NONCE_BYTES:], None
        )
    except InvalidTag:
        raise InvalidTag(_WRONG_KEY_OR_DATA) from None


def _checked_nonce(nonce: Buffer) -> bytes:
    nonce = checked_bytes(nonce, "nonce", "Use bytes.fromhex(nonce) for hex, or nonce.encode()")
    if not _MIN_NONCE_BYTES <= len(nonce) <= _MAX_NONCE_BYTES:
        raise InvalidInputError(
            f"nonce must be {_MIN_NONCE_BYTES} to {_MAX_NONCE_BYTES} bytes, not {len(nonce)}"
        )
    return nonce


def _checked_associated_data(associated_data: Optional[Buffer]) -> bytes:
    if associated_data is None:
        return b""
    return checked_bytes(associated_data, "associated_data", "Use associated_data.encode()")


def _spread(blocks: bytes) -> List[int]:
    """Spread out each block. Its first bit, the coefficient of x^0, goes into the lowest byte."""
    digits = f"{int.from_bytes(blocks, 'big'):0{8 * len(blocks)}b}".encode()
    # The digits 0 and 1 differ in the lowest bit only.
    return [
        int.from_bytes(digits[start : start + _BLOCK_BITS], "little") & _LOWEST_BITS
        for start in range(0, len(digits), _BLOCK_BITS)
    ]


def _gather(block: int) -> int:
    """Undo ``_spread`` for one block."""
    return int((block | _ZERO_DIGITS).to_bytes(_BLOCK_BITS, "little"), 2)


def _multiply_spread(left: int, right: int) -> int:
    """Multiply two blocks in GF(2^128), section 6.3.

    In the product of the integers each byte counts the pairs of bits that meet there. That is 128
    at most, so nothing carries into the next byte, and the lowest bit is the sum modulo 2.
    """
    product = left * right & _LOWEST_BITS_OF_PRODUCT
    # x^128 is x^7 + x^2 + x + 1. The first time, x^7 puts a few bits above x^127 again.
    for _ in range(2):
        high = product >> _SPREAD_BITS
        product = product & _LOWER_HALF ^ high ^ high << 8 ^ high << 16 ^ high << 56
    return product


def _zero_padding(data: bytes) -> bytes:
    return bytes(-len(data) % BLOCK_BYTES)


def _bit_length(data: bytes) -> bytes:
    return (8 * len(data)).to_bytes(_LENGTH_BYTES, "big")
