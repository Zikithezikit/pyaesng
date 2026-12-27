import copy
import json
import pickle
import re
from pathlib import Path
from typing import Any, Callable, Dict, List

import pyaes
import pytest

import pyaesng
from pyaesng import (
    AESModeOfOperationCBC,
    AESModeOfOperationCFB,
    AESModeOfOperationCTR,
    AESModeOfOperationECB,
    AESModeOfOperationOFB,
    Counter,
)
from pyaesng._engine import _CFB_WINDOW
from pyaesng.aes import AESBlockModeOfOperation
from support import BLOCK_BYTES, CFB_SEGMENT_BYTES, IV, KEY, MODE_NAMES, make_mode, seeded_bytes

MESSAGE_BYTES = 5000
# Bytes per call: whole blocks or segments where the mode needs them, part of a block otherwise.
CHUNK_BYTES = {
    "ECB": BLOCK_BYTES,
    "CBC": BLOCK_BYTES,
    "CFB": 3 * CFB_SEGMENT_BYTES,
    "OFB": 7,
    "CTR": 7,
}
MISSING_IV = (
    "{} without an iv uses zeros every time, as in pyaes. That is only safe for one message per "
    "key. Pass iv=os.urandom(16) and send it along, or iv=bytes(16) to keep the zeros"
)
NIST_SEGMENT_BYTES = {"cfb8": 1, "cfb128": 16}
TEXT = "Caf\xe9 cr\xe8me \xff\x80\x00 at 3\xb0C, \xa9 1999"

VECTORS: List[Dict[str, str]] = json.loads(
    (Path(__file__).parent / "vectors" / "sp800_38a.json").read_text()
)
MESSAGE = seeded_bytes(3, MESSAGE_BYTES)


def make_nist_mode(vector: Dict[str, str]) -> AESBlockModeOfOperation:
    key = bytes.fromhex(vector["key"])
    if vector["mode"] == "ecb":
        return AESModeOfOperationECB(key)
    iv = bytes.fromhex(vector["iv"])
    if vector["mode"] == "cbc":
        return AESModeOfOperationCBC(key, iv)
    if vector["mode"] == "ofb":
        return AESModeOfOperationOFB(key, iv)
    if vector["mode"] == "ctr":
        return AESModeOfOperationCTR(key, Counter(int.from_bytes(iv, "big")))
    return AESModeOfOperationCFB(key, iv, NIST_SEGMENT_BYTES[vector["mode"]])


def pickle_round_trip(mode: object) -> Any:
    return pickle.loads(pickle.dumps(mode))  # noqa: S301 -- our own object


@pytest.mark.parametrize(
    "vector", VECTORS, ids=lambda vector: f"{vector['mode']}-{len(vector['key']) * 4}"
)
def test_the_nist_examples(vector: Dict[str, str]) -> None:
    plaintext = bytes.fromhex(vector["plaintext"])
    ciphertext = bytes.fromhex(vector["ciphertext"])
    assert make_nist_mode(vector).encrypt(plaintext) == ciphertext
    assert make_nist_mode(vector).decrypt(ciphertext) == plaintext


@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
def test_the_base_class_implements_no_mode(method: str) -> None:
    with pytest.raises(ValueError, match=r"^not implemented$"):
        getattr(AESBlockModeOfOperation(KEY), method)(MESSAGE[:BLOCK_BYTES])


@pytest.mark.parametrize("name", ["CBC", "OFB"])
def test_without_an_iv_it_starts_from_zeros_as_in_pyaes_and_warns(name: str) -> None:
    class_name = "AESModeOfOperation" + name
    with pytest.warns(RuntimeWarning, match=re.escape(MISSING_IV.format(name))) as warned:
        mode = getattr(pyaesng, class_name)(KEY)
    assert [Path(warning.filename) for warning in warned] == [Path(__file__)]
    block = MESSAGE[:BLOCK_BYTES]
    assert mode.encrypt(block) == getattr(pyaes, class_name)(KEY).encrypt(block)


@pytest.mark.parametrize("blocks", [10, 65, 257])
@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
@pytest.mark.parametrize("name", ["ECB", "CBC"])
def test_many_blocks_in_one_call_equal_one_block_per_call(
    name: str, method: str, blocks: int
) -> None:
    data = MESSAGE[: blocks * BLOCK_BYTES]
    per_block_mode = make_mode(pyaesng, name)
    per_block = b"".join(
        getattr(per_block_mode, method)(data[start : start + BLOCK_BYTES])
        for start in range(0, len(data), BLOCK_BYTES)
    )
    assert getattr(make_mode(pyaesng, name), method)(data) == per_block


@pytest.mark.parametrize(("method", "kind"), [("encrypt", "plaintext"), ("decrypt", "ciphertext")])
@pytest.mark.parametrize("length", [0, 15, 17, 40])
@pytest.mark.parametrize("name", ["ECB", "CBC"])
def test_block_modes_refuse_data_that_is_not_whole_blocks(
    name: str, length: int, method: str, kind: str
) -> None:
    mode = make_mode(pyaesng, name)
    with pytest.raises(ValueError, match=f"{kind} block must be 16 bytes"):
        getattr(mode, method)(MESSAGE[:length])


@pytest.mark.parametrize("name", ["CFB", "OFB", "CTR"])
def test_stream_modes_return_nothing_for_nothing(name: str) -> None:
    mode = make_mode(pyaesng, name)
    assert mode.encrypt(b"") == b""
    assert mode.decrypt(b"") == b""


def test_a_cfb_segment_size_of_zero_means_one() -> None:
    mode = AESModeOfOperationCFB(KEY, IV, 0)
    assert mode.segment_bytes == 1
    assert mode.encrypt(MESSAGE[:5]) == AESModeOfOperationCFB(KEY, IV, 1).encrypt(MESSAGE[:5])


@pytest.mark.parametrize("segment_size", [BLOCK_BYTES + 1, -1])
def test_a_cfb_segment_size_that_would_lose_data_is_refused(segment_size: int) -> None:
    with pytest.raises(ValueError, match=r"^segment_size must be from 1 to 16 bytes$"):
        AESModeOfOperationCFB(KEY, IV, segment_size)


def test_cfb_without_an_iv_is_a_type_error() -> None:
    with pytest.raises(TypeError):
        make_mode(pyaesng, "CFB", None).encrypt(b"abcd")


@pytest.mark.parametrize("name", ["CBC", "CFB", "OFB"])
def test_the_iv_is_checked_before_the_key(name: str) -> None:
    with pytest.raises(ValueError, match="initialization vector must be 16 bytes"):
        getattr(pyaesng, "AESModeOfOperation" + name)(b"short key", b"short iv")


@pytest.mark.parametrize("name", ["CBC", "CFB", "OFB"])
def test_an_iv_that_is_a_number_is_a_type_error(name: str) -> None:
    # bytes(16) would make it an IV of zeros.
    with pytest.raises(TypeError):
        make_mode(pyaesng, name, BLOCK_BYTES)


def test_ctr_checks_the_key_first() -> None:
    with pytest.raises(ValueError, match="Invalid key size"):
        AESModeOfOperationCTR(b"short key", iv=b"short iv")


@pytest.mark.parametrize(
    "wrap", [lambda buffer: buffer, memoryview], ids=["bytearray", "memoryview"]
)
@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
@pytest.mark.parametrize("name", MODE_NAMES)
def test_buffers_work_and_changing_them_later_does_not_matter(
    name: str, method: str, wrap: Callable[[bytearray], Any]
) -> None:
    chunk = CHUNK_BYTES[name]
    first, second = MESSAGE[:chunk], MESSAGE[chunk : 2 * chunk]
    reference = make_mode(pyaes, name)
    expected = getattr(reference, method)(first) + getattr(reference, method)(second)
    mode = make_mode(pyaesng, name)
    buffer = bytearray(first)
    output = getattr(mode, method)(wrap(buffer))
    buffer[:] = bytes(chunk)
    assert output + getattr(mode, method)(second) == expected


@pytest.mark.parametrize("name", ["CBC", "CFB", "OFB"])
def test_changing_the_iv_buffer_after_the_constructor_does_not_matter(name: str) -> None:
    iv = bytearray(IV)
    mode = make_mode(pyaesng, name, iv)
    iv[:] = bytes(BLOCK_BYTES)
    block = MESSAGE[:BLOCK_BYTES]
    assert mode.encrypt(block) == make_mode(pyaes, name).encrypt(block)


@pytest.mark.parametrize("name", MODE_NAMES)
def test_a_str_is_data_with_one_byte_per_character(name: str) -> None:
    text = TEXT[: CHUNK_BYTES[name]]
    assert make_mode(pyaesng, name).encrypt(text) == make_mode(pyaes, name).encrypt(text)


@pytest.mark.parametrize("name", ["CBC", "OFB"])
def test_a_str_iv_has_one_byte_per_character(name: str) -> None:
    block = MESSAGE[:BLOCK_BYTES]
    expected = make_mode(pyaes, name).encrypt(block)
    assert make_mode(pyaesng, name, IV.decode("latin-1")).encrypt(block) == expected


@pytest.mark.parametrize("name", MODE_NAMES)
def test_a_character_above_255_is_refused(name: str) -> None:
    mode = make_mode(pyaesng, name)
    with pytest.raises(ValueError, match=r"^bytes must be in range\(0, 256\)$"):
        mode.encrypt("\u20ac" * CHUNK_BYTES[name])


@pytest.mark.parametrize(
    "data", [[0] * BLOCK_BYTES, BLOCK_BYTES, None], ids=["list", "int", "None"]
)
@pytest.mark.parametrize("name", MODE_NAMES)
def test_data_of_the_wrong_type_is_a_type_error(name: str, data: object) -> None:
    mode = make_mode(pyaesng, name)
    with pytest.raises(TypeError):
        mode.encrypt(data)


@pytest.mark.parametrize("name", MODE_NAMES)
def test_encrypt_and_decrypt_share_one_state_as_in_pyaes(name: str) -> None:
    chunk = CHUNK_BYTES[name]
    mode = make_mode(pyaesng, name)
    reference = make_mode(pyaes, name)
    for index, method in enumerate(["encrypt", "decrypt", "decrypt", "encrypt"]):
        data = MESSAGE[index * chunk : (index + 1) * chunk]
        assert getattr(mode, method)(data) == getattr(reference, method)(data)


@pytest.mark.parametrize(
    "duplicate", [copy.deepcopy, pickle_round_trip], ids=["deepcopy", "pickle"]
)
@pytest.mark.parametrize("name", MODE_NAMES)
def test_a_mode_copied_in_mid_stream_goes_on_from_there(
    name: str, duplicate: Callable[[Any], Any]
) -> None:
    chunk = CHUNK_BYTES[name]
    mode = make_mode(pyaesng, name)
    mode.encrypt(MESSAGE[:chunk])
    copied = duplicate(mode)
    rest = MESSAGE[chunk : 3 * chunk]
    assert copied.encrypt(rest) == mode.encrypt(rest)


@pytest.mark.parametrize("name", MODE_NAMES)
def test_a_pickle_has_no_prepared_batches_in_it(name: str) -> None:
    data = MESSAGE[: len(MESSAGE) // BLOCK_BYTES * BLOCK_BYTES]
    mode = make_mode(pyaesng, name)
    mode.encrypt(data)
    mode.decrypt(data)
    pickled = pickle.dumps(mode)
    assert b"pyaesng._batch" not in pickled
    copied = pickle.loads(pickled)  # noqa: S301 -- our own object
    assert copied.encrypt(data) == mode.encrypt(data)


@pytest.mark.parametrize("name", MODE_NAMES)
def test_a_new_cipher_object_is_used_from_then_on(name: str) -> None:
    chunk = MESSAGE[: CHUNK_BYTES[name]]
    outputs = []
    for library in (pyaes, pyaesng):
        mode = make_mode(library, name)
        mode._aes = library.AES(bytes(32))
        outputs.append(mode.encrypt(chunk))
    assert outputs[0] == outputs[1]


def test_cfb_decrypts_long_data_in_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    size = 3
    data = seeded_bytes(5, size * (2 * _CFB_WINDOW + 1))
    encrypting = AESModeOfOperationCFB(KEY, IV, size)
    ciphertext = encrypting.encrypt(data)
    decrypting = AESModeOfOperationCFB(KEY, IV, size)
    engine = decrypting._aes._engine
    encrypt_blocks = engine.encrypt_blocks
    windows: List[int] = []

    def counting_encrypt_blocks(registers: bytes) -> bytes:
        windows.append(len(registers) // BLOCK_BYTES)
        return encrypt_blocks(registers)

    monkeypatch.setattr(engine, "encrypt_blocks", counting_encrypt_blocks)
    assert decrypting.decrypt(ciphertext) == data
    assert windows == [_CFB_WINDOW, _CFB_WINDOW, 1]
    # Both have the same ciphertext behind them, so they go on in the same way.
    assert decrypting.encrypt(data) == encrypting.encrypt(data)
