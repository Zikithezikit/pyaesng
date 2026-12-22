import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pyaes
import pytest

import pyaesng
from pyaesng import (
    PADDING_NONE,
    AESModeOfOperationCBC,
    AESModeOfOperationCTR,
    AESModeOfOperationECB,
    Decrypter,
    Encrypter,
    decrypt_stream,
    encrypt_stream,
)
from pyaesng.aes import AESBlockModeOfOperation
from pyaesng.blockfeeder import BLOCK_SIZE
from support import (
    BLOCK_BYTES,
    CFB_SEGMENT_BYTES,
    IV,
    KEY,
    MODE_NAMES,
    make_mode,
    reference_ctr,
    seeded_bytes,
)

FEED_SIZES = (10, 10, 40)
MESSAGE_BYTES = 1000

WYCHEPROOF = json.loads((Path(__file__).parent / "vectors" / "aes_cbc_pkcs5_test.json").read_text())
WYCHEPROOF_CASES: List[Dict[str, Any]] = [
    case for group in WYCHEPROOF["testGroups"] for case in group["tests"]
]
MESSAGE = seeded_bytes(4, MESSAGE_BYTES)


def feed_all(feeder: Any, data: bytes) -> Any:
    return feeder.feed(data) + feeder.feed()


@pytest.mark.parametrize(
    ("name", "expected_lengths"), [("CBC", [0, 0, 32, 32]), ("CTR", [0, 4, 40, 16])]
)
def test_feeders_keep_the_last_block_back(name: str, expected_lengths: List[int]) -> None:
    encrypter = Encrypter(make_mode(pyaesng, name))
    pieces = []
    start = 0
    for size in FEED_SIZES:
        pieces.append(encrypter.feed(MESSAGE[start : start + size]))
        start += size
    pieces.append(encrypter.feed())
    assert [len(piece) for piece in pieces] == expected_lengths
    assert b"".join(pieces) == feed_all(pyaes.Encrypter(make_mode(pyaes, name)), MESSAGE[:start])


@pytest.mark.parametrize(
    "block",
    [bytes(16), b"a" * 14 + b"\x01\x02", b"\xf0" * 16],
    ids=["zero", "last-two-differ", "above-16"],
)
def test_a_decrypter_refuses_a_bad_padding_byte(block: bytes) -> None:
    decrypter = Decrypter(AESModeOfOperationECB(KEY))
    decrypter.feed(AESModeOfOperationECB(KEY).encrypt(block))
    with pytest.raises(ValueError, match="invalid padding byte"):
        decrypter.feed()


@pytest.mark.parametrize("data", [b"more", None], ids=["data", "final"])
def test_a_finished_feeder_refuses_more(data: Optional[bytes]) -> None:
    encrypter = Encrypter(make_mode(pyaesng, "CTR"))
    feed_all(encrypter, b"abc")
    with pytest.raises(ValueError, match="already finished feeder"):
        encrypter.feed(data)


def test_feeding_an_empty_str_does_not_finish() -> None:
    encrypter = Encrypter(AESModeOfOperationECB(KEY))
    assert encrypter.feed(b"abc") == b""
    assert encrypter.feed("") == b""
    assert encrypter.feed() == AESModeOfOperationECB(KEY).encrypt(b"abc" + b"\x0d" * 13)


@pytest.mark.parametrize("name", MODE_NAMES)
def test_an_empty_input_round_trips(name: str) -> None:
    ciphertext = Encrypter(make_mode(pyaesng, name)).feed()
    assert ciphertext == pyaes.Encrypter(make_mode(pyaes, name)).feed()
    assert feed_all(Decrypter(make_mode(pyaesng, name)), ciphertext) == b""


@pytest.mark.parametrize("feeder", ["Encrypter", "Decrypter"])
@pytest.mark.parametrize("name", MODE_NAMES)
def test_an_invalid_padding_option_is_reported_at_the_final_feed(name: str, feeder: str) -> None:
    data = MESSAGE[:40]
    ours = getattr(pyaesng, feeder)(make_mode(pyaesng, name), padding="bogus")
    reference = getattr(pyaes, feeder)(make_mode(pyaes, name), padding="bogus")
    assert ours.feed(data) == reference.feed(data)
    with pytest.raises(ValueError, match="invalid padding option"):
        ours.feed()


def test_cfb_feeders_have_no_padding_none() -> None:
    encrypter = Encrypter(make_mode(pyaesng, "CFB"), padding=PADDING_NONE)
    with pytest.raises(ValueError, match="invalid padding option"):
        encrypter.feed()


def test_padding_none_needs_a_whole_last_block() -> None:
    encrypter = Encrypter(AESModeOfOperationECB(KEY), padding=PADDING_NONE)
    encrypter.feed(b"abc")
    with pytest.raises(ValueError, match="invalid data length for final block"):
        encrypter.feed()


def test_padding_none_passes_whole_blocks_through() -> None:
    data = MESSAGE[: 2 * BLOCK_BYTES]
    encrypter = Encrypter(AESModeOfOperationECB(KEY), padding=PADDING_NONE)
    assert feed_all(encrypter, data) == AESModeOfOperationECB(KEY).encrypt(data)


@pytest.mark.parametrize("length", [6, 8], ids=["partial-segment", "whole-segments"])
def test_a_cfb_feeder_leaves_the_mode_where_pyaes_does(length: int) -> None:
    mode = make_mode(pyaesng, "CFB")
    reference = make_mode(pyaes, "CFB")
    data = MESSAGE[:length]
    assert feed_all(Encrypter(mode), data) == feed_all(pyaes.Encrypter(reference), data)
    following = MESSAGE[length : length + CFB_SEGMENT_BYTES]
    assert mode.encrypt(following) == reference.encrypt(following)


class OneBlockMode(AESBlockModeOfOperation):
    def encrypt(self, plaintext: bytes) -> bytes:
        return bytes(self._aes.encrypt(plaintext))


class OneBlockECB(AESModeOfOperationECB):
    def encrypt(self, plaintext: Any) -> bytes:
        return bytes(self._aes.encrypt(plaintext))


@pytest.mark.parametrize("mode_class", [OneBlockMode, OneBlockECB])
def test_a_mode_written_by_a_user_gets_one_block_per_call(mode_class: Any) -> None:
    data = MESSAGE[:70]
    ciphertext = feed_all(Encrypter(mode_class(KEY)), data)
    assert ciphertext == feed_all(pyaes.Encrypter(pyaes.AESModeOfOperationECB(KEY)), data)


def test_a_mode_written_by_a_user_gets_the_first_block_after_32_bytes_as_in_pyaes() -> None:
    data = MESSAGE[: 2 * BLOCK_BYTES]
    first = pyaes.Encrypter(pyaes.AESModeOfOperationECB(KEY)).feed(data)
    assert len(first) == BLOCK_BYTES
    assert Encrypter(OneBlockMode(KEY)).feed(data) == first


@pytest.mark.parametrize("name", ["ECB", "CBC"])
def test_ecb_and_cbc_get_all_whole_blocks_at_once(name: str) -> None:
    mode = make_mode(pyaesng, name)
    encrypter: Any = Encrypter(mode)
    lengths: List[int] = []

    def recording_encrypt(data: bytes) -> bytes:
        lengths.append(len(data))
        return bytes(mode.encrypt(data))

    encrypter._feed = recording_encrypt
    encrypter.feed(MESSAGE)
    assert lengths == [(MESSAGE_BYTES - BLOCK_BYTES) // BLOCK_BYTES * BLOCK_BYTES]


def test_data_stays_in_the_feeder_when_the_mode_raises() -> None:
    mode: Any = AESModeOfOperationCTR(KEY)
    encrypter = Encrypter(mode)
    with pytest.raises(ValueError, match="CTR needs a counter"):
        encrypter.feed(MESSAGE)
    mode._counter._counter = list(IV)
    assert encrypter.feed(b"") + encrypter.feed() == reference_ctr(KEY, IV, MESSAGE)


@pytest.mark.parametrize(
    "case",
    [case for case in WYCHEPROOF_CASES if case["result"] == "valid"],
    ids=lambda case: str(case["tcId"]),
)
def test_wycheproof_valid_cases(case: Dict[str, Any]) -> None:
    key, iv, message, ciphertext = (
        bytes.fromhex(case[field]) for field in ("key", "iv", "msg", "ct")
    )
    assert feed_all(Encrypter(AESModeOfOperationCBC(key, iv)), message) == ciphertext
    assert feed_all(Decrypter(AESModeOfOperationCBC(key, iv)), ciphertext) == message


@pytest.mark.parametrize(
    "case",
    [case for case in WYCHEPROOF_CASES if case["result"] == "invalid"],
    ids=lambda case: str(case["tcId"]),
)
def test_wycheproof_invalid_cases(case: Dict[str, Any]) -> None:
    key, iv, ciphertext = (bytes.fromhex(case[field]) for field in ("key", "iv", "ct"))
    decrypter = Decrypter(AESModeOfOperationCBC(key, iv))
    decrypter.feed(ciphertext)
    with pytest.raises(ValueError, match=r"invalid padding byte|block must be 16 bytes"):
        decrypter.feed()


@pytest.mark.parametrize("block_size", [5, 100, BLOCK_SIZE])
@pytest.mark.parametrize("name", MODE_NAMES)
def test_streams_round_trip(name: str, block_size: int) -> None:
    ciphertext = io.BytesIO()
    encrypt_stream(make_mode(pyaesng, name), io.BytesIO(MESSAGE), ciphertext, block_size)
    expected = io.BytesIO()
    pyaes.encrypt_stream(make_mode(pyaes, name), io.BytesIO(MESSAGE), expected, block_size)
    assert ciphertext.getvalue() == expected.getvalue()
    plaintext = io.BytesIO()
    decrypt_stream(
        make_mode(pyaesng, name), io.BytesIO(ciphertext.getvalue()), plaintext, block_size
    )
    assert plaintext.getvalue() == MESSAGE


class RecordingStream(io.BytesIO):
    def __init__(self) -> None:
        super().__init__(MESSAGE)
        self.sizes: List[Optional[int]] = []

    def read(self, size: Optional[int] = -1, /) -> bytes:
        self.sizes.append(size)
        return super().read(size)


def test_the_stream_helpers_read_64_kb_at_a_time() -> None:
    stream = RecordingStream()
    encrypt_stream(make_mode(pyaesng, "ECB"), stream, io.BytesIO())
    assert stream.sizes == [65536, 65536]
