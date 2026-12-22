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
    AESModeOfOperationCTR,
    AESModeOfOperationECB,
    Counter,
)
from pyaesng.aes import AESBlockModeOfOperation
from support import BLOCK_BYTES, IV, KEY, MODE_NAMES, make_mode, seeded_bytes

MESSAGE_BYTES = 5000
# Bytes per call: whole blocks where the mode needs them, part of a block otherwise.
CHUNK_BYTES = {
    "ECB": BLOCK_BYTES,
    "CBC": BLOCK_BYTES,
    "CTR": 7,
}
MISSING_IV = (
    "{} needs a 16-byte iv. pyaes silently used zeros; "
    "pass iv=bytes(16) to read data encrypted that way."
)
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
    return AESModeOfOperationCTR(key, Counter(int.from_bytes(iv, "big")))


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


@pytest.mark.parametrize("name", ["CBC"])
def test_a_missing_iv_is_refused(name: str) -> None:
    with pytest.raises(ValueError, match=re.escape(MISSING_IV.format(name))):
        getattr(pyaesng, "AESModeOfOperation" + name)(KEY)


@pytest.mark.parametrize("name", ["CBC"])
def test_a_zero_iv_reads_what_pyaes_wrote_without_one(name: str) -> None:
    block = MESSAGE[:BLOCK_BYTES]
    ciphertext = getattr(pyaes, "AESModeOfOperation" + name)(KEY).encrypt(block)
    assert make_mode(pyaesng, name, bytes(BLOCK_BYTES)).decrypt(ciphertext) == block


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


@pytest.mark.parametrize("name", ["CBC"])
def test_the_iv_is_checked_before_the_key(name: str) -> None:
    with pytest.raises(ValueError, match="initialization vector must be 16 bytes"):
        getattr(pyaesng, "AESModeOfOperation" + name)(b"short key", b"short iv")


@pytest.mark.parametrize("name", ["CBC"])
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


@pytest.mark.parametrize("name", ["CBC"])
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


@pytest.mark.parametrize("name", ["CBC"])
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
def test_a_new_cipher_object_is_used_from_then_on(name: str) -> None:
    chunk = MESSAGE[: CHUNK_BYTES[name]]
    outputs = []
    for library in (pyaes, pyaesng):
        mode = make_mode(library, name)
        mode._aes = library.AES(bytes(32))
        outputs.append(mode.encrypt(chunk))
    assert outputs[0] == outputs[1]
