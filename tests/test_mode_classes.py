import inspect
import json
import random
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple, Union

import pyaes
import pytest
from cryptography.hazmat.decrepit.ciphers import modes as decrepit_modes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from hypothesis import given, settings
from hypothesis import strategies as st

from pyaesng import CBC, CFB, CTR, ECB, OFB, AESError, InvalidInputError, InvalidTypeError
from support import (
    BATCH_EDGES,
    BLOCK_BYTES,
    CFB_SEGMENT_BYTES,
    COUNTER_LIMIT,
    KEY_SIZES,
    random_bytes,
    seeded_bytes,
)

SEGMENT_SIZES = range(1, BLOCK_BYTES + 1)
MAX_SPLIT_BLOCKS = 70
MAX_CFB_BYTES = 120
MAX_PIECES = 8
PIECE_SIZES = (1, 7)
# Ends inside a block and, for CFB, inside a segment.
PARTIAL_BYTES = 5
SPLITS = settings(derandomize=True, database=None, deadline=None, max_examples=60)

KEY = seeded_bytes(1, max(KEY_SIZES))
IV = seeded_bytes(2, BLOCK_BYTES)
MESSAGE = seeded_bytes(3, 3 * BLOCK_BYTES)

Factory = Callable[..., Any]

ReferenceMode = Union[modes.ECB, modes.ModeWithInitializationVector, modes.ModeWithNonce]

# How to make each mode here and in cryptography, from a key and an iv.
MODES: Dict[str, Tuple[Factory, Callable[[bytes], ReferenceMode]]] = {
    "ECB": (lambda key, _iv: ECB(key), lambda _iv: modes.ECB()),  # noqa: S305
    "CBC": (CBC, modes.CBC),
    "CFB8": (partial(CFB, segment_bytes=1), decrepit_modes.CFB8),
    "CFB128": (partial(CFB, segment_bytes=BLOCK_BYTES), decrepit_modes.CFB),
    "OFB": (OFB, decrepit_modes.OFB),
    "CTR": (CTR, modes.CTR),
}
WHOLE_BLOCKS = ("ECB", "CBC")
WITH_STATE: Dict[str, Factory] = {
    "CBC": CBC,
    "CFB": partial(CFB, segment_bytes=CFB_SEGMENT_BYTES),
    "OFB": OFB,
    "CTR": CTR,
}
ALL_CLASSES: Dict[str, Factory] = {"ECB": MODES["ECB"][0], **WITH_STATE}
OPPOSITE = {"encrypt": "decrypt", "decrypt": "encrypt"}
PYAES_FEEDERS = {"encrypt": pyaes.Encrypter, "decrypt": pyaes.Decrypter}

VECTORS: List[Dict[str, str]] = json.loads(
    (Path(__file__).parent / "vectors" / "sp800_38a.json").read_text()
)

directions = st.sampled_from(sorted(OPPOSITE))
cut_lists = st.lists(st.integers(min_value=0), max_size=MAX_PIECES)
seeds = st.integers(min_value=0)


def reference(name: str, key: bytes, iv: bytes, direction: str, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), MODES[name][1](iv))
    context = cipher.encryptor() if direction == "encrypt" else cipher.decryptor()
    return context.update(data) + context.finalize()


def cut(data: bytes, cuts: List[int], step: int = 1) -> List[bytes]:
    bounds = [0, *sorted(offset % (len(data) + 1) // step * step for offset in cuts), len(data)]
    return [data[start:end] for start, end in zip(bounds, bounds[1:])]


def run_pieces(mode: Any, direction: str, pieces: List[bytes]) -> bytes:
    return b"".join([getattr(mode, direction)(piece) for piece in pieces])


@pytest.mark.parametrize(
    "vector", VECTORS, ids=lambda vector: f"{vector['mode']}-{len(vector['key']) * 4}"
)
def test_the_nist_examples(vector: Dict[str, str]) -> None:
    make = MODES[vector["mode"].upper()][0]
    key, iv = bytes.fromhex(vector["key"]), bytes.fromhex(vector.get("iv", ""))
    plaintext = bytes.fromhex(vector["plaintext"])
    ciphertext = bytes.fromhex(vector["ciphertext"])
    assert make(key, iv).encrypt(plaintext) == ciphertext
    assert make(key, iv).decrypt(ciphertext) == plaintext


@pytest.mark.parametrize("blocks", BATCH_EDGES)
@pytest.mark.parametrize("name", MODES)
def test_every_mode_matches_cryptography_at_the_batch_edges(name: str, blocks: int) -> None:
    rng = random.Random(f"{name} {blocks}")
    key = random_bytes(rng, rng.choice(KEY_SIZES))
    iv = random_bytes(rng, BLOCK_BYTES)
    short_by = 0 if name in WHOLE_BLOCKS else rng.randrange(BLOCK_BYTES)
    plaintext = random_bytes(rng, max(0, blocks * BLOCK_BYTES - short_by))
    make = MODES[name][0]
    ciphertext = make(key, iv).encrypt(plaintext)
    assert ciphertext == reference(name, key, iv, "encrypt", plaintext)
    assert make(key, iv).decrypt(ciphertext) == plaintext


@SPLITS
@given(
    name=st.sampled_from(sorted(MODES)),
    direction=directions,
    size=st.integers(0, MAX_SPLIT_BLOCKS * BLOCK_BYTES),
    cuts=cut_lists,
    seed=seeds,
)
def test_a_message_cut_into_any_pieces_gives_what_cryptography_gives_for_all_of_it(
    name: str, direction: str, size: int, cuts: List[int], seed: int
) -> None:
    rng = random.Random(seed)
    key = random_bytes(rng, rng.choice(KEY_SIZES))
    iv = random_bytes(rng, BLOCK_BYTES)
    step = BLOCK_BYTES if name in WHOLE_BLOCKS else 1
    data = random_bytes(rng, size // step * step)
    pieces = cut(data, cuts, step)
    expected = reference(name, key, iv, direction, data)
    assert run_pieces(MODES[name][0](key, iv), direction, pieces) == expected


def pyaes_cfb(key: bytes, iv: bytes, segment_bytes: int, direction: str, data: bytes) -> bytes:
    feeder = PYAES_FEEDERS[direction](pyaes.AESModeOfOperationCFB(key, iv, segment_bytes))
    return b"".join([feeder.feed(data), feeder.feed()])


@SPLITS
@given(
    segment_bytes=st.sampled_from(SEGMENT_SIZES),
    direction=directions,
    size=st.integers(0, MAX_CFB_BYTES),
    cuts=cut_lists,
    seed=seeds,
)
def test_cfb_cut_anywhere_gives_what_the_pyaes_feeders_give_for_the_whole_message(
    segment_bytes: int, direction: str, size: int, cuts: List[int], seed: int
) -> None:
    rng = random.Random(seed)
    key = random_bytes(rng, rng.choice(KEY_SIZES))
    iv = random_bytes(rng, BLOCK_BYTES)
    data = random_bytes(rng, size)
    mode = CFB(key, iv, segment_bytes=segment_bytes)
    expected = pyaes_cfb(key, iv, segment_bytes, direction, data)
    assert run_pieces(mode, direction, cut(data, cuts)) == expected


@pytest.mark.parametrize("piece_size", PIECE_SIZES)
@pytest.mark.parametrize("direction", OPPOSITE)
@pytest.mark.parametrize("segment_bytes", SEGMENT_SIZES)
def test_cfb_in_small_pieces_gives_what_the_pyaes_feeders_give_for_every_segment_size(
    segment_bytes: int, direction: str, piece_size: int
) -> None:
    data = seeded_bytes(segment_bytes, len(MESSAGE) + PARTIAL_BYTES)
    pieces = [data[start : start + piece_size] for start in range(0, len(data), piece_size)]
    mode = CFB(KEY, IV, segment_bytes=segment_bytes)
    expected = pyaes_cfb(KEY, IV, segment_bytes, direction, data)
    assert run_pieces(mode, direction, pieces) == expected


@pytest.mark.parametrize(
    ("start", "blocks"),
    [
        (COUNTER_LIMIT - 1, 3),
        ((1 << 64) - 1, 3),
        ((1 << 32) - 1, 3),
        (0xFF, 3),
        (COUNTER_LIMIT - 30, 64),
        (COUNTER_LIMIT - 1, 64),
        (COUNTER_LIMIT - 63, 64),
        (COUNTER_LIMIT - 255, 256),
        (COUNTER_LIMIT - 300, 1025),
    ],
)
def test_ctr_counts_all_16_bytes_big_endian_and_wraps_to_zero(start: int, blocks: int) -> None:
    counter_blocks = b"".join(
        [((start + index) % COUNTER_LIMIT).to_bytes(BLOCK_BYTES, "big") for index in range(blocks)]
    )
    keystream = reference("ECB", KEY, b"", "encrypt", counter_blocks)
    iv = start.to_bytes(BLOCK_BYTES, "big")
    zeros = bytes(len(keystream))
    assert CTR(KEY, iv).encrypt(zeros) == keystream
    step = max(PIECE_SIZES)
    pieces = [zeros[offset : offset + step] for offset in range(0, len(zeros), step)]
    assert run_pieces(CTR(KEY, iv), "decrypt", pieces) == keystream


@pytest.mark.parametrize("first", OPPOSITE)
@pytest.mark.parametrize("name", WITH_STATE)
def test_an_object_refuses_the_second_direction_and_goes_on_in_the_first(
    name: str, first: str
) -> None:
    second = OPPOSITE[first]
    mode = WITH_STATE[name](KEY, IV)
    head = getattr(mode, first)(MESSAGE[:BLOCK_BYTES])
    with pytest.raises(AESError) as refused:
        getattr(mode, second)(MESSAGE[BLOCK_BYTES:])
    assert type(refused.value) is AESError
    assert str(refused.value) == f"this {name} object {first}s, make a new one to {second}"
    tail = getattr(mode, first)(MESSAGE[BLOCK_BYTES:])
    assert head + tail == getattr(WITH_STATE[name](KEY, IV), first)(MESSAGE)


def refused_calls(name: str) -> List[Tuple[Any, type]]:
    calls: List[Tuple[Any, type]] = [("text", InvalidTypeError), (5, InvalidTypeError)]
    if name == "CBC":
        calls.append((MESSAGE[: BLOCK_BYTES + 3], InvalidInputError))
    return calls


@pytest.mark.parametrize("direction", OPPOSITE)
@pytest.mark.parametrize("name", WITH_STATE)
def test_a_refused_call_changes_neither_the_direction_nor_the_state(
    name: str, direction: str
) -> None:
    head_bytes = BLOCK_BYTES if name == "CBC" else PARTIAL_BYTES
    mode = WITH_STATE[name](KEY, IV)
    output = []
    for piece in (MESSAGE[:head_bytes], MESSAGE[head_bytes:]):
        for data, error in refused_calls(name):
            for method in OPPOSITE:
                with pytest.raises(error):
                    getattr(mode, method)(data)
        output.append(getattr(mode, direction)(piece))
    assert b"".join(output) == getattr(WITH_STATE[name](KEY, IV), direction)(MESSAGE)


def test_ecb_goes_both_ways_on_one_object() -> None:
    mode = ECB(KEY)
    ciphertext = mode.encrypt(MESSAGE)
    assert mode.decrypt(ciphertext) == MESSAGE
    assert mode.encrypt(MESSAGE) == ciphertext
    assert ciphertext == reference("ECB", KEY, b"", "encrypt", MESSAGE)


@pytest.mark.parametrize("name", ALL_CLASSES)
def test_an_empty_call_returns_empty_bytes(name: str) -> None:
    for method in OPPOSITE:
        assert getattr(ALL_CLASSES[name](KEY, IV), method)(b"") == b""


@pytest.mark.parametrize("direction", OPPOSITE)
@pytest.mark.parametrize("name", WITH_STATE)
def test_an_empty_call_in_the_middle_of_a_message_changes_nothing(
    name: str, direction: str
) -> None:
    head_bytes = BLOCK_BYTES if name == "CBC" else PARTIAL_BYTES
    pieces = [b"", MESSAGE[:head_bytes], b"", MESSAGE[head_bytes:], b""]
    expected = getattr(WITH_STATE[name](KEY, IV), direction)(MESSAGE)
    assert run_pieces(WITH_STATE[name](KEY, IV), direction, pieces) == expected


def test_segment_bytes_is_required_and_has_to_be_named() -> None:
    parameter = inspect.signature(CFB).parameters["segment_bytes"]
    assert parameter.kind is parameter.KEYWORD_ONLY
    assert parameter.default is parameter.empty


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
@pytest.mark.parametrize("method", OPPOSITE)
@pytest.mark.parametrize("name", ALL_CLASSES)
def test_buffers_give_bytes_and_changing_them_later_does_not_matter(
    name: str, method: str, wrap: Callable[[bytearray], Any]
) -> None:
    expected = getattr(ALL_CLASSES[name](KEY, IV), method)(MESSAGE)
    key, iv, data = bytearray(KEY), bytearray(IV), bytearray(MESSAGE)
    mode = ALL_CLASSES[name](wrap(key), wrap(iv))
    head = getattr(mode, method)(wrap(data)[:BLOCK_BYTES])
    for buffer in (key, iv, data):
        buffer[:] = bytes(len(buffer))
    tail = getattr(mode, method)(MESSAGE[BLOCK_BYTES:])
    assert type(head) is bytes
    assert head + tail == expected


def readable_forms(value: bytes) -> List[str]:
    number = int.from_bytes(value, "big")
    return [repr(value), value.hex(), value.decode("latin-1"), str(number), hex(number)]


@pytest.mark.parametrize("name", ALL_CLASSES)
def test_repr_shows_no_key_iv_or_counter(name: str) -> None:
    key = bytes(range(ord("A"), ord("A") + max(KEY_SIZES)))
    iv = bytes(range(ord("a"), ord("a") + BLOCK_BYTES))
    next_counter = (int.from_bytes(iv, "big") + 1).to_bytes(BLOCK_BYTES, "big")
    mode = ALL_CLASSES[name](key, iv)
    mode.encrypt(MESSAGE[:BLOCK_BYTES])
    shown = repr(mode) + str(mode)
    for secret in (key, iv, next_counter):
        for form in readable_forms(secret):
            assert form not in shown
