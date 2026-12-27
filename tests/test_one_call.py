import json
import random
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pyaesng import (
    AESGCM,
    CBC,
    CTR,
    InvalidPaddingError,
    decrypt,
    decrypt_cbc,
    decrypt_ctr,
    encrypt,
    encrypt_cbc,
    encrypt_ctr,
    pad,
    unpad,
)
from support import (
    BATCH_EDGES,
    BLOCK_BYTES,
    CUT_OFF_ADVICE,
    KEY_SIZES,
    WRONG_PADDING,
    exactly,
    peak_memory,
    random_bytes,
    reference_ctr,
    seeded_bytes,
)

BLOCK_BITS = 8 * BLOCK_BYTES
BYTE_VALUES = 256
SHORT_LENGTHS = range(2 * BLOCK_BYTES + 2)

WYCHEPROOF = json.loads((Path(__file__).parent / "vectors" / "aes_cbc_pkcs5_test.json").read_text())
WYCHEPROOF_CASES: List[Dict[str, Any]] = [
    case for group in WYCHEPROOF["testGroups"] for case in group["tests"]
]
KEY = seeded_bytes(1, max(KEY_SIZES))
IV = seeded_bytes(2, BLOCK_BYTES)
MESSAGE = seeded_bytes(3, 3 * BLOCK_BYTES + 5)
BIG_MESSAGE = seeded_bytes(4, 1 << 20)

ONE_CALL: Dict[str, Callable[..., bytes]] = {
    "encrypt_cbc": encrypt_cbc,
    "decrypt_cbc": decrypt_cbc,
    "encrypt_ctr": encrypt_ctr,
    "decrypt_ctr": decrypt_ctr,
}


def reference_pad(data: bytes) -> bytes:
    padder = padding.PKCS7(BLOCK_BITS).padder()
    return padder.update(data) + padder.finalize()


def reference_unpad(data: bytes) -> Optional[bytes]:
    unpadder = padding.PKCS7(BLOCK_BITS).unpadder()
    try:
        return unpadder.update(data) + unpadder.finalize()
    except ValueError:
        return None


def reference_cbc(key: bytes, iv: bytes, direction: str, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    context = cipher.encryptor() if direction == "encrypt" else cipher.decryptor()
    return context.update(data) + context.finalize()


def reference_decrypt_cbc(data: bytes, key: bytes, iv: bytes) -> Optional[bytes]:
    try:
        plaintext = reference_cbc(key, iv, "decrypt", data)
    except ValueError:
        return None
    return reference_unpad(plaintext)


def assert_unpad_matches_cryptography(data: bytes) -> None:
    expected = reference_unpad(data)
    if expected is None:
        with pytest.raises(InvalidPaddingError, match=exactly(WRONG_PADDING)):
            unpad(data)
    else:
        assert unpad(data) == expected


def assert_decrypt_cbc_matches_cryptography(data: bytes, key: bytes, iv: bytes) -> None:
    expected = reference_decrypt_cbc(data, key, iv)
    if expected is None:
        message = (
            f"data must be a multiple of 16 bytes for CBC, not {len(data)}. {CUT_OFF_ADVICE}"
            if len(data) % BLOCK_BYTES
            else WRONG_PADDING
        )
        with pytest.raises(InvalidPaddingError, match=exactly(message)):
            decrypt_cbc(data, key, iv)
    else:
        assert decrypt_cbc(data, key, iv) == expected


def broken_paddings() -> List[bytes]:
    """Plaintexts of whole blocks whose padding is wrong, each byte of the padding in turn."""
    plaintexts = [MESSAGE[:BLOCK_BYTES] + bytes(BLOCK_BYTES)]
    plaintexts += [
        MESSAGE[: 2 * BLOCK_BYTES - 1] + bytes([last])
        for last in (0, BLOCK_BYTES + 1, BYTE_VALUES - 1)
    ]
    for size in range(2, BLOCK_BYTES + 1):
        padded = pad(MESSAGE[: 2 * BLOCK_BYTES - size])
        for position in range(len(padded) - size, len(padded) - 1):
            broken = bytearray(padded)
            broken[position] ^= 1
            plaintexts.append(bytes(broken))
    return plaintexts


@pytest.mark.parametrize("length", SHORT_LENGTHS)
def test_pad_matches_cryptography_and_unpad_takes_it_off(length: int) -> None:
    data = MESSAGE[:length]
    assert pad(data) == reference_pad(data)
    assert unpad(pad(data)) == data


@pytest.mark.parametrize("filler", [bytes(2 * BLOCK_BYTES - 1), MESSAGE[: 2 * BLOCK_BYTES - 1]])
def test_unpad_judges_every_last_byte_as_cryptography_does(filler: bytes) -> None:
    for last in range(BYTE_VALUES):
        assert_unpad_matches_cryptography(filler + bytes([last]))
        assert_unpad_matches_cryptography(bytes([last]) * 2 * BLOCK_BYTES)


def test_unpad_refuses_a_wrong_byte_anywhere_in_the_padding() -> None:
    for plaintext in broken_paddings():
        assert reference_unpad(plaintext) is None
        with pytest.raises(InvalidPaddingError, match=exactly(WRONG_PADDING)):
            unpad(plaintext)


@pytest.mark.parametrize("size", [0, 1, BLOCK_BYTES - 1, BLOCK_BYTES + 1, 2 * BLOCK_BYTES + 1])
def test_unpad_refuses_empty_data_and_data_that_is_not_whole_blocks(size: int) -> None:
    with pytest.raises(InvalidPaddingError, match=exactly(WRONG_PADDING)):
        unpad(bytes([1]) * size)


@pytest.mark.parametrize(
    "length", [*SHORT_LENGTHS, *(blocks * BLOCK_BYTES - 1 for blocks in BATCH_EDGES[1:])]
)
def test_encrypt_cbc_and_decrypt_cbc_match_cryptography_and_the_class(length: int) -> None:
    rng = random.Random(length)
    key = random_bytes(rng, rng.choice(KEY_SIZES))
    iv = random_bytes(rng, BLOCK_BYTES)
    data = random_bytes(rng, length)
    ciphertext = reference_cbc(key, iv, "encrypt", reference_pad(data))
    assert encrypt_cbc(data, key, iv) == ciphertext
    assert CBC(key, iv).encrypt(pad(data)) == ciphertext
    assert decrypt_cbc(ciphertext, key, iv) == data


@pytest.mark.parametrize("case", WYCHEPROOF_CASES, ids=lambda case: str(case["tcId"]))
def test_wycheproof_cases(case: Dict[str, Any]) -> None:
    key, iv, message, ciphertext = (
        bytes.fromhex(case[field]) for field in ("key", "iv", "msg", "ct")
    )
    if case["result"] == "valid":
        assert encrypt_cbc(message, key, iv) == ciphertext
        assert decrypt_cbc(ciphertext, key, iv) == message
    else:
        with pytest.raises(InvalidPaddingError, match=exactly(WRONG_PADDING)):
            decrypt_cbc(ciphertext, key, iv)


def test_decrypt_cbc_refuses_every_broken_padding() -> None:
    for plaintext in broken_paddings():
        ciphertext = reference_cbc(KEY, IV, "encrypt", plaintext)
        assert reference_decrypt_cbc(ciphertext, KEY, IV) is None
        with pytest.raises(InvalidPaddingError, match=exactly(WRONG_PADDING)):
            decrypt_cbc(ciphertext, KEY, IV)


def test_decrypt_cbc_on_cut_or_changed_data_does_what_cryptography_does() -> None:
    ciphertext = encrypt_cbc(MESSAGE, KEY, IV)
    for end in range(len(ciphertext)):
        assert_decrypt_cbc_matches_cryptography(ciphertext[:end], KEY, IV)
        assert_decrypt_cbc_matches_cryptography(ciphertext[end:], KEY, IV)
    for position in range(len(ciphertext)):
        changed = bytearray(ciphertext)
        changed[position] ^= 1
        assert_decrypt_cbc_matches_cryptography(bytes(changed), KEY, IV)
    assert_decrypt_cbc_matches_cryptography(ciphertext, KEY[::-1], IV)
    assert_decrypt_cbc_matches_cryptography(ciphertext, KEY, IV[::-1])


@pytest.mark.parametrize("blocks", BATCH_EDGES[1:])
def test_encrypt_ctr_and_decrypt_ctr_match_cryptography_and_the_class(blocks: int) -> None:
    rng = random.Random(blocks)
    key = random_bytes(rng, rng.choice(KEY_SIZES))
    iv = random_bytes(rng, BLOCK_BYTES)
    data = random_bytes(rng, blocks * BLOCK_BYTES - rng.randrange(BLOCK_BYTES))
    ciphertext = reference_ctr(key, iv, data)
    assert encrypt_ctr(data, key, iv) == ciphertext
    assert CTR(key, iv).encrypt(data) == ciphertext
    assert decrypt_ctr(ciphertext, key, iv) == data
    assert CTR(key, iv).decrypt(ciphertext) == data


@pytest.mark.parametrize("name", ONE_CALL)
def test_the_one_call_functions_take_data_key_and_iv_by_name(name: str) -> None:
    function = ONE_CALL[name]
    data = encrypt_cbc(MESSAGE, KEY, IV) if name == "decrypt_cbc" else MESSAGE
    assert function(data=data, key=KEY, iv=IV) == function(data, KEY, IV)


@pytest.mark.parametrize(
    "name", ["encrypt", "decrypt", "encrypt_ctr", "decrypt_ctr", "decrypt_cbc"]
)
def test_a_big_message_takes_less_than_three_times_its_memory(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # GHASH itself needs no memory, but seconds when every integer is traced.
    monkeypatch.setattr(AESGCM, "_hash", lambda *_: 0)
    padded = reference_pad(BIG_MESSAGE)
    call = {
        "encrypt": partial(encrypt, BIG_MESSAGE, KEY),
        "decrypt": partial(decrypt, encrypt(BIG_MESSAGE, KEY), KEY),
        "encrypt_ctr": partial(encrypt_ctr, BIG_MESSAGE, KEY, IV),
        "decrypt_ctr": partial(decrypt_ctr, BIG_MESSAGE, KEY, IV),
        "decrypt_cbc": partial(decrypt_cbc, reference_cbc(KEY, IV, "encrypt", padded), KEY, IV),
    }[name]
    assert peak_memory(call) < 3 * len(BIG_MESSAGE)
