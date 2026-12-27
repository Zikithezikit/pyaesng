import json
import os
import random
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
from cryptography import exceptions
from cryptography.hazmat.primitives.ciphers import aead

from pyaesng import (
    AESGCM,
    InvalidInputError,
    InvalidTag,
    _gcm,
)
from support import (
    BATCH_EDGES,
    BLOCK_BYTES,
    GCM_NONCE_BYTES,
    KEY,
    KEY_SIZES,
    TAG_BYTES,
    WRONG_TAG,
    exactly,
    random_bytes,
    reference_ecb,
    seeded_bytes,
)

MIN_NONCE_BYTES = 8
MAX_NONCE_BYTES = 128
BLOCK_BITS = 8 * BLOCK_BYTES
# R of SP 800-38D section 6.3.
REDUCTION = 0xE1 << BLOCK_BITS - 8
# Bit 0 of a block is the highest bit of the integer, so this block is the polynomial 1.
ONE = 1 << BLOCK_BITS - 1
LENGTH_BYTES = 8
# GCM counts in 32 bits only, section 6.2.
WRAP = 1 << 32
# Section 5.2.1.1: at most 2**39 - 256 bits of plaintext.
MAX_DATA_BYTES = (2**39 - 256) // 8

NONCE_SIZES = (8, 9, GCM_NONCE_BYTES, 15, 16, 17, 60, 127, 128)
REFUSED_NONCE_SIZES = (0, 1, 7, 129, 300)
AAD_SIZES = (0, 1, 15, 16, 17, 64)
NONCE = bytes(range(GCM_NONCE_BYTES))
AAD = b"header"
MESSAGE = seeded_bytes(4, 100)
# The real limit is too much for a test, so it is lowered to see that it is applied.
LOWERED_LIMIT = 20

VECTORS = [
    case
    for group in json.loads((Path(__file__).parent / "vectors" / "aes_gcm_test.json").read_text())[
        "testGroups"
    ]
    for case in group["tests"]
]
TAKEN = [case for case in VECTORS if MIN_NONCE_BYTES <= len(case["iv"]) // 2 <= MAX_NONCE_BYTES]
REFUSED = [case for case in VECTORS if case not in TAKEN]


def fields(case: Dict[str, Any]) -> List[bytes]:
    return [bytes.fromhex(case[name]) for name in ("key", "iv", "aad", "msg", "ct", "tag")]


def multiply(left: int, right: int) -> int:
    """Algorithm 1 of SP 800-38D section 6.3, one bit at a time."""
    product = 0
    for bit in reversed(range(BLOCK_BITS)):
        if left >> bit & 1:
            product ^= right
        right = (right >> 1) ^ (REDUCTION if right & 1 else 0)
    return product


def inverse(value: int) -> int:
    """Raise value to 2**128 - 2, which is its inverse in GF(2**128)."""
    exponent = 2**BLOCK_BITS - 2
    result = ONE
    for bit in reversed(range(BLOCK_BITS)):
        result = multiply(result, result)
        if exponent >> bit & 1:
            result = multiply(result, value)
    return result


def hash_subkey(key: bytes) -> int:
    return int.from_bytes(reference_ecb(key, bytes(BLOCK_BYTES)), "big")


def nonce_tail(nonce_bytes: int, extra: bytes) -> bytes:
    """The blocks after the first of a nonce of ``nonce_bytes`` ending in ``extra``, section 7.1."""
    return (
        extra
        + bytes(-nonce_bytes % BLOCK_BYTES + LENGTH_BYTES)
        + (8 * nonce_bytes).to_bytes(LENGTH_BYTES, "big")
    )


def first_counter(key: bytes, nonce: bytes) -> int:
    """J0 of section 7.1 for a nonce of 16 bytes or more: GHASH of the nonce and its length."""
    blocks = nonce[:BLOCK_BYTES] + nonce_tail(len(nonce), nonce[BLOCK_BYTES:])
    digest = 0
    for start in range(0, len(blocks), BLOCK_BYTES):
        block = int.from_bytes(blocks[start : start + BLOCK_BYTES], "big")
        digest = multiply(digest ^ block, hash_subkey(key))
    return digest


def nonce_for_first_counter(key: bytes, counter: int, extra: bytes) -> bytes:
    """Find the nonce of 16 + len(extra) bytes that ends in ``extra`` and gives J0 = counter.

    GHASH is a chain of XORs and multiplications by H, so it can be run backwards from J0 to the
    first block of the nonce.
    """
    tail = nonce_tail(BLOCK_BYTES + len(extra), extra)
    divisor = inverse(hash_subkey(key))
    state = counter
    for start in reversed(range(0, len(tail), BLOCK_BYTES)):
        state = multiply(state, divisor) ^ int.from_bytes(tail[start : start + BLOCK_BYTES], "big")
    return multiply(state, divisor).to_bytes(BLOCK_BYTES, "big") + extra


def first_keystream_block(key: bytes, counter: int) -> bytes:
    """Encrypt inc32(J0), section 6.2, which encrypts the first block of plaintext."""
    following = counter - counter % WRAP + (counter + 1) % WRAP
    return reference_ecb(key, following.to_bytes(BLOCK_BYTES, "big"))


def flip_bit(data: bytes, index: int) -> bytes:
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


def refuse(*_: object) -> bytes:
    raise AssertionError("the cipher ran before the input was checked")


def refusing_aesgcm(monkeypatch: pytest.MonkeyPatch) -> AESGCM:
    """Make an AESGCM that may only check its input. A hash in a traceback gives its key away."""
    aesgcm = AESGCM(KEY)
    monkeypatch.setattr(aesgcm, "_crypt", refuse)
    monkeypatch.setattr(aesgcm, "_tag", refuse)
    return aesgcm


def test_the_inverse_in_the_tests_is_right() -> None:
    value = int.from_bytes(seeded_bytes(5, BLOCK_BYTES), "big")
    assert multiply(value, inverse(value)) == ONE


@pytest.mark.parametrize(
    ("left", "right"),
    [
        # All bits set, so as many pairs of them as possible meet in one place.
        (b"\xff" * BLOCK_BYTES, b"\xff" * BLOCK_BYTES),
        (bytes(BLOCK_BYTES), b"\xff" * BLOCK_BYTES),
        *[
            (seeded_bytes(seed, BLOCK_BYTES), seeded_bytes(100 + seed, BLOCK_BYTES))
            for seed in range(20)
        ],
    ],
)
def test_the_product_of_integers_is_that_of_section_6_3(left: bytes, right: bytes) -> None:
    product = _gcm._multiply_spread(_gcm._spread(left)[0], _gcm._spread(right)[0])
    expected = multiply(int.from_bytes(left, "big"), int.from_bytes(right, "big"))
    assert _gcm._gather(product) == expected


@pytest.mark.parametrize("extra_bytes", [0, 4, 20])
def test_the_first_counter_block_in_the_tests_is_that_of_cryptography(extra_bytes: int) -> None:
    nonce = seeded_bytes(extra_bytes, BLOCK_BYTES + extra_bytes)
    keystream = aead.AESGCM(KEY).encrypt(nonce, bytes(BLOCK_BYTES), None)[:BLOCK_BYTES]
    assert keystream == first_keystream_block(KEY, first_counter(KEY, nonce))
    counter = first_counter(KEY, nonce) ^ 1
    assert first_counter(KEY, nonce_for_first_counter(KEY, counter, nonce[BLOCK_BYTES:])) == counter


@pytest.mark.parametrize("case", TAKEN, ids=lambda case: str(case["tcId"]))
def test_wycheproof_cases_with_nonces_cryptography_takes(case: Dict[str, Any]) -> None:
    key, nonce, aad, message, ciphertext, tag = fields(case)
    if case["result"] == "valid":
        assert aead.AESGCM(key).encrypt(nonce, message, aad) == ciphertext + tag
        assert AESGCM(key).encrypt(nonce, message, aad) == ciphertext + tag
        assert AESGCM(key).decrypt(nonce, ciphertext + tag, aad) == message
    else:
        with pytest.raises(exceptions.InvalidTag):
            aead.AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
        with pytest.raises(InvalidTag, match=exactly(WRONG_TAG)):
            AESGCM(key).decrypt(nonce, ciphertext + tag, aad)


@pytest.mark.parametrize("case", REFUSED, ids=lambda case: str(case["tcId"]))
def test_wycheproof_nonces_that_cryptography_refuses_are_refused(case: Dict[str, Any]) -> None:
    key, nonce, aad, message, ciphertext, tag = fields(case)
    with pytest.raises(ValueError, match="Nonce"):
        aead.AESGCM(key).encrypt(nonce, message, aad)
    refusal = exactly(f"nonce must be 8 to 128 bytes, not {len(nonce)}")
    with pytest.raises(InvalidInputError, match=refusal):
        AESGCM(key).encrypt(nonce, message, aad)
    with pytest.raises(InvalidInputError, match=refusal):
        AESGCM(key).decrypt(nonce, ciphertext + tag, aad)


def test_the_vectors_include_counter_wraps_and_both_kinds_of_refused_nonce() -> None:
    assert any("CounterWrap" in case["flags"] for case in TAKEN)
    refused_sizes = {len(case["iv"]) // 2 for case in REFUSED}
    assert min(refused_sizes) < MIN_NONCE_BYTES
    assert max(refused_sizes) > MAX_NONCE_BYTES


@pytest.mark.parametrize("blocks", BATCH_EDGES)
def test_messages_around_the_batch_sizes_match_cryptography_in_both_directions(
    blocks: int,
) -> None:
    rng = random.Random(blocks)
    for message_bytes in (BLOCK_BYTES * blocks, BLOCK_BYTES * blocks + 7):
        key = random_bytes(rng, rng.choice(KEY_SIZES))
        nonce = random_bytes(rng, rng.choice(NONCE_SIZES))
        message = random_bytes(rng, message_bytes)
        aad = random_bytes(rng, rng.choice(AAD_SIZES))
        sealed = aead.AESGCM(key).encrypt(nonce, message, aad)
        assert AESGCM(key).encrypt(nonce, message, aad) == sealed
        assert AESGCM(key).decrypt(nonce, sealed, aad) == message


@pytest.mark.parametrize("nonce_bytes", NONCE_SIZES)
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_every_key_size_and_nonce_size_matches_cryptography(
    key_size: int, nonce_bytes: int
) -> None:
    rng = random.Random(key_size * nonce_bytes)
    key = random_bytes(rng, key_size)
    nonce = random_bytes(rng, nonce_bytes)
    for aad in [None, *(random_bytes(rng, size) for size in AAD_SIZES)]:
        message = random_bytes(rng, rng.randrange(3 * BLOCK_BYTES))
        sealed = aead.AESGCM(key).encrypt(nonce, message, aad)
        assert AESGCM(key).encrypt(nonce, message, aad) == sealed
        assert AESGCM(key).decrypt(nonce, sealed, aad) == message


@pytest.mark.parametrize("extra_bytes", [0, 4, 20])
@pytest.mark.parametrize(
    ("low_bits", "blocks"),
    [
        # J0 itself is the last counter before the wrap, so the message starts at 0.
        (WRAP - 1, 3),
        (WRAP - 2, 3),
        # The wrap falls inside a batch of the engine.
        (WRAP - 50, 100),
        (WRAP - 70, 1100),
    ],
)
def test_the_counter_wraps_in_its_low_32_bits_as_in_cryptography(
    low_bits: int, blocks: int, extra_bytes: int
) -> None:
    rng = random.Random(low_bits + extra_bytes)
    key = random_bytes(rng, max(KEY_SIZES))
    counter = int.from_bytes(random_bytes(rng, BLOCK_BYTES), "big")
    counter += low_bits - counter % WRAP
    nonce = nonce_for_first_counter(key, counter, random_bytes(rng, extra_bytes))
    message = random_bytes(rng, BLOCK_BYTES * blocks + 5)
    sealed = aead.AESGCM(key).encrypt(nonce, message, AAD)
    assert AESGCM(key).encrypt(nonce, message, AAD) == sealed
    assert AESGCM(key).decrypt(nonce, sealed, AAD) == message


def test_one_object_seals_and_opens_many_messages_in_any_order() -> None:
    rng = random.Random(7)
    aesgcm = AESGCM(KEY)
    reference = aead.AESGCM(KEY)
    for _ in range(20):
        nonce = random_bytes(rng, rng.choice(NONCE_SIZES))
        message = random_bytes(rng, rng.randrange(5 * BLOCK_BYTES))
        aad = rng.choice([None, random_bytes(rng, rng.randrange(40))])
        sealed = reference.encrypt(nonce, message, aad)
        if rng.getrandbits(1):
            assert aesgcm.decrypt(nonce, sealed, aad) == message
            assert aesgcm.encrypt(nonce, message, aad) == sealed
        else:
            assert aesgcm.encrypt(nonce, message, aad) == sealed
            assert aesgcm.decrypt(nonce, sealed, aad) == message
        with pytest.raises(InvalidTag):
            aesgcm.decrypt(nonce, flip_bit(sealed, -1), aad)


def tampered(field: str, index: int) -> List[Any]:
    sealed = aead.AESGCM(KEY).encrypt(NONCE, MESSAGE, AAD)
    arguments = {"nonce": NONCE, "data": sealed, "associated_data": AAD}
    arguments[field] = flip_bit(arguments[field], index)
    return [arguments["nonce"], arguments["data"], arguments["associated_data"]]


@pytest.mark.parametrize(
    ("field", "index"),
    [
        ("nonce", 0),
        ("nonce", -1),
        ("associated_data", 0),
        ("associated_data", -1),
        # The first and last byte of the ciphertext, then of the tag.
        ("data", 0),
        ("data", len(MESSAGE) - 1),
        ("data", len(MESSAGE)),
        ("data", -1),
    ],
)
def test_a_changed_input_fails_before_anything_is_decrypted(
    monkeypatch: pytest.MonkeyPatch, field: str, index: int
) -> None:
    arguments = tampered(field, index)
    aesgcm = AESGCM(KEY)
    monkeypatch.setattr(aesgcm, "_crypt", refuse)
    with pytest.raises(InvalidTag, match=exactly(WRONG_TAG)):
        aesgcm.decrypt(*arguments)


def test_a_rejected_message_leaves_nothing_in_the_traceback_that_helps_to_forge() -> None:
    # With a nonce of this size the first counter block comes from the hash key.
    nonce = seeded_bytes(6, BLOCK_BYTES)
    sealed = aead.AESGCM(KEY).encrypt(nonce, MESSAGE, AAD)
    counter = first_counter(KEY, nonce)
    first_block = counter.to_bytes(BLOCK_BYTES, "big")
    tag = sealed[-TAG_BYTES:]
    tag_mask = reference_ecb(KEY, first_block)
    digest = bytes(left ^ right for left, right in zip(tag, tag_mask))
    blocks = [tag, first_block, tag_mask, digest, reference_ecb(KEY, bytes(BLOCK_BYTES))]
    secrets = [*blocks, *[int.from_bytes(block, "big") for block in blocks]]
    with pytest.raises(InvalidTag) as raised:
        AESGCM(KEY).decrypt(nonce, flip_bit(sealed, -1), AAD)
    for entry in raised.traceback[1:]:
        assert not [value for value in entry.locals.values() if value in secrets]


@pytest.mark.parametrize("aad", [None, b"", b"\x00", AAD + b"\x00", AAD[:-1]])
def test_associated_data_that_differs_fails(aad: Optional[bytes]) -> None:
    sealed = AESGCM(KEY).encrypt(NONCE, MESSAGE, AAD)
    with pytest.raises(InvalidTag, match=exactly(WRONG_TAG)):
        AESGCM(KEY).decrypt(NONCE, sealed, aad)


@pytest.mark.parametrize("over", [-1, 0, 1, BLOCK_BYTES])
def test_only_longer_messages_build_the_tables(over: int) -> None:
    # The block with the lengths is hashed as well.
    message = seeded_bytes(over, _gcm._BYTES_WITHOUT_TABLES - BLOCK_BYTES + over)
    aesgcm = AESGCM(KEY)
    sealed = aesgcm.encrypt(NONCE, message, None)
    assert sealed == aead.AESGCM(KEY).encrypt(NONCE, message, None)
    assert ("_hash_tables" in vars(aesgcm)) == (over > 0)
    # From here on the object has hashed enough for the tables to pay off.
    assert aesgcm.decrypt(NONCE, sealed, None) == message
    assert "_hash_tables" in vars(aesgcm)


@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_a_wrong_key_fails(key_size: int) -> None:
    key = seeded_bytes(key_size, key_size)
    sealed = AESGCM(key).encrypt(NONCE, MESSAGE, AAD)
    with pytest.raises(InvalidTag, match=exactly(WRONG_TAG)):
        AESGCM(flip_bit(key, -1)).decrypt(NONCE, sealed, AAD)


@pytest.mark.parametrize("data_bytes", range(TAG_BYTES))
def test_data_shorter_than_a_tag_fails(data_bytes: int) -> None:
    with pytest.raises(InvalidTag, match=exactly(WRONG_TAG)):
        AESGCM(KEY).decrypt(NONCE, bytes(data_bytes), None)


def test_no_associated_data_is_the_same_as_empty() -> None:
    sealed = AESGCM(KEY).encrypt(NONCE, MESSAGE, None)
    assert sealed == AESGCM(KEY).encrypt(NONCE, MESSAGE, b"")
    assert AESGCM(KEY).decrypt(NONCE, sealed, b"") == MESSAGE
    assert AESGCM(KEY).decrypt(NONCE, sealed, None) == MESSAGE


@pytest.mark.parametrize("nonce_bytes", REFUSED_NONCE_SIZES)
@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
def test_nonces_that_cryptography_refuses_are_refused_before_anything_runs(
    monkeypatch: pytest.MonkeyPatch, method: str, nonce_bytes: int
) -> None:
    nonce = seeded_bytes(nonce_bytes, nonce_bytes)
    with pytest.raises(ValueError, match="Nonce"):
        getattr(aead.AESGCM(KEY), method)(nonce, bytes(TAG_BYTES), None)
    with pytest.raises(
        InvalidInputError, match=exactly(f"nonce must be 8 to 128 bytes, not {nonce_bytes}")
    ):
        getattr(refusing_aesgcm(monkeypatch), method)(nonce, bytes(TAG_BYTES), None)


@pytest.mark.parametrize("bit_length", [128, 192, 256])
def test_generate_key_makes_new_keys_of_the_size_asked(
    monkeypatch: pytest.MonkeyPatch, bit_length: int
) -> None:
    first = AESGCM.generate_key(bit_length)
    assert len(first) * 8 == bit_length
    assert first != AESGCM.generate_key(bit_length)
    key = seeded_bytes(bit_length, bit_length // 8)
    monkeypatch.setattr(os, "urandom", {len(key): key}.__getitem__)
    assert AESGCM.generate_key(bit_length) == key


@pytest.mark.parametrize("bit_length", [0, 16, 32, 64, 127, 512])
def test_generate_key_refuses_other_sizes(bit_length: int) -> None:
    with pytest.raises(
        InvalidInputError, match=exactly(f"bit_length must be 128, 192 or 256, not {bit_length}")
    ):
        AESGCM.generate_key(bit_length)


def test_generate_key_needs_a_bit_length() -> None:
    generate_key: Any = AESGCM.generate_key
    with pytest.raises(TypeError):
        generate_key()


def test_generate_key_can_be_called_on_an_object_as_in_cryptography() -> None:
    assert len(AESGCM(KEY).generate_key(128)) == len(aead.AESGCM(KEY).generate_key(128))


def test_invalid_tag_is_not_the_class_of_cryptography() -> None:
    assert not issubclass(InvalidTag, exceptions.InvalidTag)


def test_data_over_the_limit_of_section_5_2_1_1_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_DATA_BYTES == 68719476704
    assert _gcm._MAX_DATA_BYTES == MAX_DATA_BYTES
    aesgcm = AESGCM(KEY)
    too_long = aesgcm.encrypt(NONCE, bytes(LOWERED_LIMIT + 1), None)
    monkeypatch.setattr(_gcm, "_MAX_DATA_BYTES", LOWERED_LIMIT)
    longest = bytes(LOWERED_LIMIT)
    assert aesgcm.decrypt(NONCE, aesgcm.encrypt(NONCE, longest, None), None) == longest
    with pytest.raises(
        InvalidInputError, match=exactly(f"data must be at most {LOWERED_LIMIT} bytes for AES-GCM")
    ):
        aesgcm.encrypt(NONCE, longest + b"\x00", None)
    with pytest.raises(InvalidTag, match=exactly(WRONG_TAG)):
        aesgcm.decrypt(NONCE, too_long, None)
