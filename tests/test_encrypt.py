import os
import traceback
from array import array
from mmap import mmap
from typing import Any, Callable

import pytest
from cryptography.hazmat.primitives.ciphers import aead

from pyaesng import (
    AESGCM,
    ECB,
    InvalidKeyError,
    InvalidTag,
    decrypt,
    encrypt,
    encrypt_ctr,
    generate_key,
)
from support import (
    GCM_NONCE_BYTES,
    IV,
    KEY_SIZES,
    TAG_BYTES,
    WRONG_TAG,
    exactly,
    reference_ctr,
    reference_ecb,
    run_python,
    seeded_bytes,
)

OVERHEAD = GCM_NONCE_BYTES + TAG_BYTES
KEY_BYTES = 32
KEY = seeded_bytes(1, KEY_BYTES)
MESSAGE = seeded_bytes(2, 100)
SHORT_MESSAGE = b"hello"
NONCE = seeded_bytes(3, GCM_NONCE_BYTES)
CALLS = 200
MESSAGE_SIZES = (0, 1, 15, 16, 17, 1000)
WRONG = "wrong key, or the data was changed"

HMAC_ON_USE = """
import sys
import pyaesng
loaded = ["hmac" in sys.modules]
sealed = pyaesng.encrypt(b"data", pyaesng.generate_key())
loaded.append("hmac" in sys.modules)
try:
    pyaesng.decrypt(sealed, pyaesng.generate_key())
except pyaesng.InvalidTag:
    pass
loaded.append("hmac" in sys.modules)
print(loaded)
"""


def hex_key(digits: int) -> bytes:
    return bytes(KEY.hex()[:digits], "ascii")


def assert_refused_as_changed(sealed: bytes, key: bytes = KEY) -> None:
    with pytest.raises(InvalidTag, match=exactly(WRONG)) as raised:
        decrypt(sealed, key)
    assert raised.value.__cause__ is None
    printed = "".join(traceback.format_exception(raised.type, raised.value, raised.tb))
    # What AESGCM.decrypt says about the nonce is no business of decrypt's.
    assert WRONG_TAG not in printed


def sealed_with(key: bytes, nonce: bytes, data: bytes) -> bytes:
    return nonce + aead.AESGCM(key).encrypt(nonce, data, None)


@pytest.mark.parametrize("size", MESSAGE_SIZES)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_encrypt_writes_nonce_ciphertext_and_tag(
    monkeypatch: pytest.MonkeyPatch, key_size: int, size: int
) -> None:
    key = seeded_bytes(key_size, key_size)
    data = seeded_bytes(size, size)
    monkeypatch.setattr(os, "urandom", {GCM_NONCE_BYTES: NONCE}.__getitem__)
    assert encrypt(data, key) == sealed_with(key, NONCE, data)


@pytest.mark.parametrize("size", MESSAGE_SIZES)
def test_encrypt_adds_28_bytes_that_cryptography_opens(size: int) -> None:
    data = seeded_bytes(size, size)
    sealed = encrypt(data, KEY)
    assert len(sealed) == size + OVERHEAD
    assert (
        aead.AESGCM(KEY).decrypt(sealed[:GCM_NONCE_BYTES], sealed[GCM_NONCE_BYTES:], None) == data
    )


@pytest.mark.parametrize("size", MESSAGE_SIZES)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_decrypt_opens_what_cryptography_sealed(key_size: int, size: int) -> None:
    key = seeded_bytes(key_size, key_size)
    data = seeded_bytes(size, size)
    assert decrypt(sealed_with(key, NONCE, data), key) == data


def test_two_calls_never_give_the_same_nonce() -> None:
    nonces = {encrypt(SHORT_MESSAGE, KEY)[:GCM_NONCE_BYTES] for _ in range(CALLS)}
    assert len(nonces) == CALLS


def test_mmap_and_array_are_valid_input_for_mypy_too() -> None:
    mapped = mmap(-1, len(MESSAGE))
    mapped[:] = MESSAGE
    assert decrypt(encrypt(mapped, KEY), array("B", KEY)) == MESSAGE


@pytest.mark.parametrize("kind", [bytearray, memoryview])
def test_bytearray_and_memoryview_are_valid_input(kind: Any) -> None:
    sealed = encrypt(kind(bytearray(MESSAGE)), kind(bytearray(KEY)))
    assert decrypt(kind(bytearray(sealed)), kind(bytearray(KEY))) == MESSAGE


def test_every_flipped_bit_is_refused() -> None:
    sealed = encrypt(SHORT_MESSAGE, KEY)
    for bit in range(8 * len(sealed)):
        changed = bytearray(sealed)
        changed[bit // 8] ^= 1 << bit % 8
        assert_refused_as_changed(bytes(changed))


def test_every_shorter_length_is_refused() -> None:
    sealed = encrypt(SHORT_MESSAGE, KEY)
    for length in range(len(sealed)):
        assert_refused_as_changed(sealed[:length])


@pytest.mark.parametrize("extra", [b"\x00", b"\xff"])
def test_one_byte_more_is_refused(extra: bytes) -> None:
    sealed = encrypt(SHORT_MESSAGE, KEY)
    assert_refused_as_changed(sealed + extra)
    assert_refused_as_changed(extra + sealed)


@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_a_wrong_key_is_refused(key_size: int) -> None:
    sealed = encrypt(SHORT_MESSAGE, KEY)
    assert_refused_as_changed(sealed, seeded_bytes(key_size + 1, key_size))
    wrong_key = bytearray(KEY)
    wrong_key[-1] ^= 1
    assert_refused_as_changed(sealed, bytes(wrong_key))


def test_a_key_of_a_wrong_size_is_a_key_error_and_not_a_wrong_message() -> None:
    with pytest.raises(InvalidKeyError, match=r"^key must be 16, 24 or 32 bytes, not 5\."):
        decrypt(b"", bytes(5))


@pytest.mark.parametrize("function", [encrypt, decrypt])
@pytest.mark.parametrize(
    "key", [hex_key(32), hex_key(32).upper(), b"0123456789abcdefABCDEF0123456789"]
)
def test_32_hex_digits_are_refused_with_advice(function: Callable[..., bytes], key: bytes) -> None:
    advice = "key is 32 hex digits, not 32 random bytes. Use bytes.fromhex(key.decode())"
    with pytest.raises(InvalidKeyError, match=exactly(advice)):
        function(encrypt(SHORT_MESSAGE, KEY), key)
    with pytest.raises(InvalidKeyError, match=exactly(advice)):
        function(encrypt(SHORT_MESSAGE, KEY), bytearray(key))


@pytest.mark.parametrize("last", [b"g", b"G", b" ", b"\xff"])
def test_32_bytes_that_are_not_all_hex_digits_are_a_key(last: bytes) -> None:
    key = hex_key(31) + last
    assert decrypt(encrypt(MESSAGE, key), key) == MESSAGE


@pytest.mark.parametrize("digits", [16, 24])
def test_16_and_24_hex_digits_are_ordinary_keys(digits: int) -> None:
    key = hex_key(digits)
    sealed = encrypt(MESSAGE, key)
    assert (
        aead.AESGCM(key).decrypt(sealed[:GCM_NONCE_BYTES], sealed[GCM_NONCE_BYTES:], None)
        == MESSAGE
    )
    assert decrypt(sealed_with(key, NONCE, MESSAGE), key) == MESSAGE


def test_the_other_functions_take_32_hex_digits() -> None:
    key = hex_key(32)
    sealed = aead.AESGCM(key).encrypt(NONCE, MESSAGE, None)
    assert AESGCM(key).encrypt(NONCE, MESSAGE, None) == sealed
    assert AESGCM(key).decrypt(NONCE, sealed, None) == MESSAGE
    assert ECB(key).encrypt(MESSAGE[:32]) == reference_ecb(key, MESSAGE[:32])
    assert encrypt_ctr(MESSAGE, key, IV) == reference_ctr(key, IV, MESSAGE)


def test_generate_key_gives_32_bytes_that_differ_every_time() -> None:
    keys = {generate_key() for _ in range(CALLS)}
    assert len(keys) == CALLS
    assert {len(key) for key in keys} == {KEY_BYTES}
    key = generate_key()
    assert decrypt(encrypt(MESSAGE, key), key) == MESSAGE


def test_generate_key_takes_its_bytes_from_os_urandom(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "urandom", {KEY_BYTES: KEY}.__getitem__)
    assert generate_key() == KEY


def test_importing_and_encrypting_leave_hmac_unloaded_and_decrypting_loads_it() -> None:
    result = run_python("-c", HMAC_ON_USE)
    assert result.stdout == "[False, False, True]\n", result.stderr
