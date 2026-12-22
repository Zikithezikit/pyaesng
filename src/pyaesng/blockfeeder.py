"""Encryption and decryption of data that arrives in pieces, with padding."""

from typing import BinaryIO, Callable, Optional

from ._schedule import BLOCK_BYTES
from .aes import (
    PADDING_DEFAULT,
    PADDING_NONE,
    AESBlockModeOfOperation,
    AESSegmentModeOfOperation,
    AESStreamModeOfOperation,
)
from .util import _Bufferable, append_PKCS7_padding, strip_PKCS7_padding, to_bufferable

# In pyaes the names this module imports can be imported from it as well.
__all__ = [
    "BLOCK_SIZE",
    "PADDING_DEFAULT",
    "PADDING_NONE",
    "AESBlockModeOfOperation",
    "AESSegmentModeOfOperation",
    "AESStreamModeOfOperation",
    "BlockFeeder",
    "Decrypter",
    "Encrypter",
    "append_PKCS7_padding",
    "decrypt_stream",
    "encrypt_stream",
    "strip_PKCS7_padding",
    "to_bufferable",
]

# What the stream helpers read at a time. The 8 KB of pyaes would not fill the largest batch.
BLOCK_SIZE = 65536


class BlockFeeder:
    """Passes data on to a mode in pieces of the right size and finishes the message.

    The last 16 bytes are always held back, because they may turn out to be the ones with the
    padding.

    Args:
        mode: The mode of operation.
        feed: Its method for all data but the end.
        final: Its method for the end of the data, which also takes the padding option.
        padding: ``PADDING_DEFAULT`` is PKCS#7 for ECB and CBC and no padding for the other modes.
            ``PADDING_NONE`` turns PKCS#7 off. An option the mode does not have raises a
            ``ValueError`` when the message is finished.
    """

    def __init__(
        self,
        mode: AESBlockModeOfOperation,
        feed: Callable[[bytes], bytes],
        final: Callable[[bytes, str], bytes],
        padding: str = PADDING_DEFAULT,
    ) -> None:
        self._mode = mode
        self._feed = feed
        self._final = final
        self._buffer: Optional[bytes] = b""
        self._padding = padding

    def feed(self, data: Optional[_Bufferable] = None) -> bytes:
        """Take more data, or finish the message.

        Args:
            data: The next piece, of any length. ``None`` finishes the message, and nothing can be
                fed after that.

        Returns:
            The output that is ready so far, which may be empty.

        Raises:
            ValueError: The message was finished before, its length does not suit the mode, or the
                padding is wrong.
        """
        if self._buffer is None:
            raise ValueError("already finished feeder")
        if data is None:
            result = self._final(self._buffer, self._padding)
            self._buffer = None
            return result
        buffer = self._buffer + to_bufferable(data)
        output = []
        start = 0
        try:
            while len(buffer) - start > BLOCK_BYTES:
                size = self._mode._can_consume(len(buffer) - start - BLOCK_BYTES)
                if size == 0:
                    break
                output.append(self._feed(buffer[start : start + size]))
                start += size
        finally:
            # If the mode raises, what it has not taken stays for the next call.
            self._buffer = buffer[start:]
        return b"".join(output)


class Encrypter(BlockFeeder):
    """Takes plaintext and returns ciphertext. The arguments are those of ``BlockFeeder``."""

    def __init__(self, mode: AESBlockModeOfOperation, padding: str = PADDING_DEFAULT) -> None:
        super().__init__(mode, mode.encrypt, mode._final_encrypt, padding)


class Decrypter(BlockFeeder):
    """Takes ciphertext and returns plaintext. The arguments are those of ``BlockFeeder``."""

    def __init__(self, mode: AESBlockModeOfOperation, padding: str = PADDING_DEFAULT) -> None:
        super().__init__(mode, mode.decrypt, mode._final_decrypt, padding)


def encrypt_stream(
    mode: AESBlockModeOfOperation,
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    block_size: int = BLOCK_SIZE,
    padding: str = PADDING_DEFAULT,
) -> None:
    """Encrypt ``in_stream`` to its end into ``out_stream``.

    Args:
        mode: The mode of operation.
        in_stream: A binary file or another object with ``read``.
        out_stream: A binary file or another object with ``write``.
        block_size: Bytes to read at a time.
        padding: As for ``BlockFeeder``.
    """
    _feed_stream(Encrypter(mode, padding), in_stream, out_stream, block_size)


def decrypt_stream(
    mode: AESBlockModeOfOperation,
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    block_size: int = BLOCK_SIZE,
    padding: str = PADDING_DEFAULT,
) -> None:
    """Decrypt ``in_stream`` to its end into ``out_stream``.

    The arguments are those of ``encrypt_stream``. Output is written as it is decrypted, before the
    padding at the end can be checked.
    """
    _feed_stream(Decrypter(mode, padding), in_stream, out_stream, block_size)


def _feed_stream(
    feeder: BlockFeeder, in_stream: BinaryIO, out_stream: BinaryIO, block_size: int
) -> None:
    while chunk := in_stream.read(block_size):
        out_stream.write(feeder.feed(chunk))
    out_stream.write(feeder.feed())
