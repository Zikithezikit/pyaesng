"""The modes of operation of SP 800-38A.

None of them notices when a ciphertext was changed. ``pyaesng.encrypt`` does.
"""

from typing import Optional

from ._checks import (
    DECODE_TEXT,
    ENCODE_TEXT,
    Buffer,
    checked_blocks,
    checked_bytes,
    checked_int,
    checked_iv,
)
from ._cipher import Cipher
from ._engine import COUNTER_LIMIT, KeystreamMode
from ._errors import AESError, InvalidInputError
from ._schedule import BLOCK_BYTES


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

    ``_state`` starts as the iv and is always the 16 bytes that go into the next block. A subclass
    implements ``_encrypt`` and ``_decrypt``, which take checked data and move the state on.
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

    Changed data goes unnoticed. Where you can choose the format, take ``encrypt``.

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
        self._state = (self._state + ciphertext)[-BLOCK_BYTES:]
        return ciphertext

    def _decrypt(self, ciphertext: bytes) -> bytes:
        plaintext = self._engine.cbc_decrypt(ciphertext, self._state)
        self._state = (self._state + ciphertext)[-BLOCK_BYTES:]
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
        # The input since the last whole segment. The next call starts with it again.
        self._open_segment = b""

    def _encrypt(self, plaintext: bytes) -> bytes:
        plaintext = self._open_segment + plaintext
        ciphertext = self._engine.cfb_encrypt(
            self._filled(plaintext), self._state, self._segment_bytes
        )
        return self._new_output(plaintext, ciphertext, ciphertext)

    def _decrypt(self, ciphertext: bytes) -> bytes:
        ciphertext = self._open_segment + ciphertext
        plaintext = self._engine.cfb_decrypt(
            self._filled(ciphertext), self._state, self._segment_bytes
        )
        return self._new_output(ciphertext, plaintext, ciphertext)

    def _filled(self, data: bytes) -> bytes:
        """Fill the last segment with zeros. They change nothing in the output before them."""
        return data + bytes(-len(data) % self._segment_bytes)

    def _new_output(self, data: bytes, output: bytes, ciphertext: bytes) -> bytes:
        """Move the state on and return the part of the output that no call has returned yet."""
        returned = len(self._open_segment)
        whole = len(data) - len(data) % self._segment_bytes
        self._open_segment = data[whole:]
        self._state = (self._state + ciphertext[:whole])[-BLOCK_BYTES:]
        return output[returned : len(data)]


class _StreamMode(_Mode, KeystreamMode):
    def _encrypt(self, plaintext: bytes) -> bytes:
        return self._xor_keystream(plaintext)

    def _decrypt(self, ciphertext: bytes) -> bytes:
        return self._xor_keystream(ciphertext)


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
        self._keystream += self._engine.ofb_keystream(self._state, blocks)
        self._state = self._keystream[-BLOCK_BYTES:]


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
        self._keystream += self._engine.ctr_keystream(counter, blocks)
        self._state = ((counter + blocks) % COUNTER_LIMIT).to_bytes(BLOCK_BYTES, "big")
