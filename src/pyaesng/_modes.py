"""The modes of operation without authentication: SP 800-38A and IGE.

None of them notices when a ciphertext was changed. ``pyaesng.encrypt`` does.
"""

from io import BytesIO
from typing import Optional

from ._checks import (
    DECODE_TEXT,
    ENCODE_TEXT,
    Buffer,
    checked_blocks,
    checked_bytes,
    checked_int,
    checked_iv,
    checked_key,
)
from ._cipher import Cipher
from ._engine import COUNTER_LIMIT, PART_BYTES, Engine, KeystreamMode, parts
from ._errors import AESError, InvalidInputError, InvalidPaddingError
from ._schedule import BLOCK_BYTES

_IGE_IV_BYTES = 2 * BLOCK_BYTES
_WRONG_PADDING = "the padding is wrong: wrong key or iv, or the data was changed or never padded"


class ECB(Cipher):
    """Every block on its own, SP 800-38A section 6.1.

    Equal blocks of plaintext give equal blocks of ciphertext. This is for single blocks and for
    formats that ask for it, not for messages.

    Args:
        key: 16, 24 or 32 bytes.

    Raises:
        InvalidKeyError: The key has another size.
    """

    def encrypt(self, data: Buffer) -> bytes:
        """Encrypt whole blocks.

        Raises:
            InvalidInputError: ``data`` is not a multiple of 16 bytes.
        """
        return self._engine.encrypt_blocks(checked_blocks(data, "ECB", ENCODE_TEXT))

    def decrypt(self, data: Buffer) -> bytes:
        """Decrypt whole blocks.

        Raises:
            InvalidInputError: ``data`` is not a multiple of 16 bytes.
        """
        return self._engine.decrypt_blocks(checked_blocks(data, "ECB", DECODE_TEXT))


class _Mode(Cipher):
    """What the modes with a state have in common.

    ``_state`` starts as the iv. Its first 16 bytes are always those that go into the next block,
    and only ``CFB`` puts more behind them. A subclass implements ``_encrypt`` and ``_decrypt``,
    which take checked data and move the state on.
    """

    def __init__(self, key: Buffer, iv: Buffer) -> None:
        super().__init__(key)
        # Whoever sent the data often sent the iv too, and can cause the error below. Tools that log
        # local variables with a traceback would show the key.
        del key
        self._state = checked_iv(iv, type(self).__name__)
        self._direction: Optional[str] = None

    def encrypt(self, data: Buffer) -> bytes:
        """Encrypt the next piece of a message.

        Raises:
            AESError: This object has decrypted before.
        """
        plaintext = self._checked_data(data, ENCODE_TEXT)
        self._set_direction("encrypt")
        return self._encrypt(plaintext)

    def decrypt(self, data: Buffer) -> bytes:
        """Decrypt the next piece of a message.

        Raises:
            AESError: This object has encrypted before.
        """
        ciphertext = self._checked_data(data, DECODE_TEXT)
        self._set_direction("decrypt")
        return self._decrypt(ciphertext)

    def _checked_data(self, data: Buffer, str_advice: str) -> bytes:
        return checked_bytes(data, "data", str_advice)

    def _set_direction(self, direction: str) -> None:
        if self._direction not in (None, direction):
            raise AESError(
                f"this {type(self).__name__} object {self._direction}s, make a new one to "
                f"{direction}"
            )
        self._direction = direction

    def _encrypt(self, plaintext: bytes) -> bytes:
        raise NotImplementedError

    def _decrypt(self, ciphertext: bytes) -> bytes:
        raise NotImplementedError


class CBC(_Mode):
    """Cipher block chaining, SP 800-38A section 6.2, for whole blocks and without padding.

    ``encrypt_cbc`` and ``decrypt_cbc`` take a message of any length. Changed data goes unnoticed.
    Where you can choose the format, take ``encrypt``.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new and random for every message.

    Raises:
        InvalidInputError: The key or the iv has another size, or a call gets data that is not a
            multiple of 16 bytes.
    """

    def _checked_data(self, data: Buffer, str_advice: str) -> bytes:
        return checked_blocks(data, "CBC", str_advice)

    def _encrypt(self, plaintext: bytes) -> bytes:
        ciphertext = self._engine.cbc_encrypt(plaintext, self._state)
        self._state = ciphertext[-BLOCK_BYTES:] or self._state
        return ciphertext

    def _decrypt(self, ciphertext: bytes) -> bytes:
        plaintext = self._engine.cbc_decrypt(ciphertext, self._state)
        self._state = ciphertext[-BLOCK_BYTES:] or self._state
        return plaintext


class CFB(_Mode):
    """Cipher feedback, SP 800-38A section 6.3, for data of any length.

    Changed data goes unnoticed. Where you can choose the format, take ``encrypt``.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new and random for every message.
        segment_bytes: From 1 to 16, the same for both sides. OpenSSL's ``cfb`` has 16 and its
            ``cfb8`` has 1, which is what pyaes uses unless told otherwise.

    Raises:
        InvalidInputError: One of the arguments has another size.
    """

    def __init__(self, key: Buffer, iv: Buffer, *, segment_bytes: int) -> None:
        try:
            super().__init__(key, iv)
        finally:
            # See _Mode.
            del key
        if not 1 <= checked_int(segment_bytes, "segment_bytes") <= BLOCK_BYTES:
            raise InvalidInputError(
                f"segment_bytes must be from 1 to {BLOCK_BYTES}, not {segment_bytes}"
            )
        self._segment_bytes = segment_bytes

    def _encrypt(self, plaintext: bytes) -> bytes:
        plaintext = self._state[BLOCK_BYTES:] + plaintext
        ciphertext = self._engine.cfb_encrypt(
            self._filled(plaintext), self._state[:BLOCK_BYTES], self._segment_bytes
        )
        return self._new_output(plaintext, ciphertext, ciphertext)

    def _decrypt(self, ciphertext: bytes) -> bytes:
        ciphertext = self._state[BLOCK_BYTES:] + ciphertext
        plaintext = self._engine.cfb_decrypt(
            self._filled(ciphertext), self._state[:BLOCK_BYTES], self._segment_bytes
        )
        return self._new_output(ciphertext, plaintext, ciphertext)

    def _filled(self, data: bytes) -> bytes:
        """Fill the last segment with zeros. They change nothing in the output before them."""
        return data + bytes(-len(data) % self._segment_bytes)

    def _new_output(self, data: bytes, output: bytes, ciphertext: bytes) -> bytes:
        """Move the state on and return the part of the output that no call has returned yet.

        Behind the 16 bytes for the next segment the state has the input since the last whole one,
        because the next call starts with it again. Both change in one step, or a call that is
        interrupted in between could not be repeated.
        """
        returned = len(self._state) - BLOCK_BYTES
        whole = len(data) - len(data) % self._segment_bytes
        register = self._state[:BLOCK_BYTES] + ciphertext[max(0, whole - BLOCK_BYTES) : whole]
        self._state = register[-BLOCK_BYTES:] + data[whole:]
        return output[returned : len(data)]


class _StreamMode(_Mode, KeystreamMode):
    def _encrypt(self, plaintext: bytes) -> bytes:
        if len(plaintext) <= PART_BYTES:
            return self._xor_keystream(plaintext)
        output = BytesIO()
        for part in parts(plaintext):
            output.write(self._xor_keystream(part))
        return output.getvalue()

    def _decrypt(self, ciphertext: bytes) -> bytes:
        return self._encrypt(ciphertext)


class OFB(_StreamMode):
    """Output feedback, SP 800-38A section 6.4, for data of any length.

    Changed data goes unnoticed. Where you can choose the format, take ``encrypt``.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new for every message. Two messages with the same key and iv give away the
            XOR of their contents.

    Raises:
        InvalidInputError: The key or the iv has another size.
    """

    def _add_keystream(self, blocks: int) -> None:
        keystream = self._engine.ofb_keystream(self._state, blocks)
        # The state moves first. A call that is interrupted in between then loses keystream, and the
        # next one doesn't use it again.
        self._state = keystream[-BLOCK_BYTES:]
        self._keystream += keystream


class CTR(_StreamMode):
    """Counter mode, SP 800-38A section 6.5, for data of any length.

    Changed data goes unnoticed. Where you can choose the format, take ``encrypt``.

    Args:
        key: 16, 24 or 32 bytes.
        iv: The first counter block, 16 bytes. The whole block counts up as one big-endian number
            and wraps from 2**128 - 1 to 0. No two blocks encrypted with one key may have the same
            counter block, or they give away the XOR of their contents.

    Raises:
        InvalidInputError: The key or the iv has another size.
    """

    def _add_keystream(self, blocks: int) -> None:
        counter = int.from_bytes(self._state, "big")
        keystream = self._engine.ctr_keystream(counter, blocks)
        # See OFB.
        self._state = ((counter + blocks) % COUNTER_LIMIT).to_bytes(BLOCK_BYTES, "big")
        self._keystream += keystream


def pad(data: Buffer) -> bytes:
    """Fill data up to whole blocks with 1 to 16 bytes of PKCS#7 padding, RFC 5652 section 6.3."""
    data = checked_bytes(data, "data", ENCODE_TEXT)
    missing = BLOCK_BYTES - len(data) % BLOCK_BYTES
    return data + bytes([missing]) * missing


def unpad(data: Buffer) -> bytes:
    """Check the padding that ``pad`` added and remove it.

    Raises:
        InvalidPaddingError: ``data`` doesn't end with such a padding.
    """
    message = _without_padding(checked_bytes(data, "data", DECODE_TEXT))
    if message is None:
        # Tools that log local variables with a traceback would show the decrypted data.
        del data
        raise InvalidPaddingError(_WRONG_PADDING)
    return message


def encrypt_cbc(data: Buffer, key: Buffer, iv: Buffer) -> bytes:
    """Encrypt a message in CBC mode with PKCS#7 padding.

    Changed data goes unnoticed. Where you can choose the format, take ``encrypt``.

    Args:
        data: The message, of any length.
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new and random for every message.

    Returns:
        The ciphertext, 1 to 16 bytes longer than ``data``.

    Raises:
        InvalidInputError: The key or the iv has another size.
    """
    return CBC(key, iv).encrypt(pad(data))


def decrypt_cbc(data: Buffer, key: Buffer, iv: Buffer) -> bytes:
    """Decrypt a message in CBC mode and remove its PKCS#7 padding.

    The padding is no protection. Whoever can change the data or the iv can change the message, and
    whoever can tell an error here from success can decrypt it with a few thousand tries per block.
    Check a MAC over both before you call this, or use ``decrypt``.

    The arguments are those of ``encrypt_cbc``.

    Raises:
        InvalidPaddingError: The padding is wrong, or ``data`` is not a multiple of 16 bytes.
        InvalidInputError: The key or the iv has another size.
    """
    engine = Engine(checked_key(key))
    # See _Mode.
    del key
    iv = checked_iv(iv, "CBC")
    try:
        data = checked_blocks(data, "CBC", DECODE_TEXT)
    except InvalidInputError as error:
        # One error to catch for everything that can be wrong with the data.
        raise InvalidPaddingError(*error.args) from None
    message = _without_padding(engine.cbc_decrypt(data, iv))
    if message is None:
        raise InvalidPaddingError(_WRONG_PADDING)
    return message


def encrypt_ctr(data: Buffer, key: Buffer, iv: Buffer) -> bytes:
    """Encrypt a message in CTR mode.

    Changed data goes unnoticed. Where you can choose the format, take ``encrypt``.

    Args:
        data: The message, of any length.
        key: 16, 24 or 32 bytes.
        iv: The first counter block, 16 bytes, as for ``CTR``. ``os.urandom(16)`` for every message
            is safe, the same one twice is not.

    Raises:
        InvalidInputError: The key or the iv has another size.
    """
    return CTR(key, iv).encrypt(data)


def decrypt_ctr(data: Buffer, key: Buffer, iv: Buffer) -> bytes:
    """Decrypt a message in CTR mode. The arguments and errors are those of ``encrypt_ctr``."""
    try:
        cipher = CTR(key, iv)
    finally:
        # See _Mode.
        del key
    return cipher.decrypt(data)


def encrypt_ige(data: Buffer, key: Buffer, iv: Buffer) -> bytes:
    """Encrypt whole blocks in IGE mode, which Telegram uses.

    Every block is XORed with the ciphertext block before it, encrypted, and XORed with the
    plaintext block before it. The arguments have the order of cryptg. Changed data goes unnoticed.

    Args:
        data: The plaintext, a multiple of 16 bytes.
        key: 16, 24 or 32 bytes.
        iv: 32 bytes. The first half stands for the ciphertext block before the message, the second
            half for the plaintext block, as in OpenSSL and Telegram.

    Raises:
        InvalidInputError: One of the arguments has another size.
    """
    return Engine(checked_key(key)).ige_encrypt(
        checked_blocks(data, "IGE", ENCODE_TEXT), checked_iv(iv, "IGE", _IGE_IV_BYTES)
    )


def decrypt_ige(data: Buffer, key: Buffer, iv: Buffer) -> bytes:
    """Decrypt whole blocks in IGE mode. The arguments and errors are those of ``encrypt_ige``."""
    engine = Engine(checked_key(key))
    # See _Mode.
    del key
    return engine.ige_decrypt(
        checked_blocks(data, "IGE", DECODE_TEXT), checked_iv(iv, "IGE", _IGE_IV_BYTES)
    )


def _without_padding(data: bytes) -> Optional[bytes]:
    """Remove PKCS#7 padding, or return ``None`` if it is wrong.

    An error raised here would show the decrypted data to tools that log local variables.
    """
    size = data[-1] if data else 0
    if len(data) % BLOCK_BYTES or not 1 <= size <= BLOCK_BYTES:
        return None
    return data[:-size] if data[-size:] == bytes([size]) * size else None
