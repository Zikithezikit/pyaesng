"""The AES block cipher and the ECB, CBC and CTR modes of operation.

None of the modes notices when a ciphertext was changed. If that can happen, protect the ciphertext
with a MAC and check it before decrypting.
"""

from typing import List, Optional, Protocol, Sequence

from ._engine import COUNTER_LIMIT, Engine, xor_bytes
from ._schedule import BLOCK_BYTES, Key
from .util import _Bufferable, to_bufferable

__all__ = [
    "AES",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCTR",
    "AESModeOfOperationECB",
    "Counter",
]

_MISSING_IV = (
    "{} needs a 16-byte iv. pyaes silently used zeros; "
    "pass iv=bytes(16) to read data encrypted that way."
)
_MISSING_COUNTER = (
    "CTR needs a counter or iv. pyaes silently used Counter(1); "
    "pass counter=Counter(1) to read data encrypted that way."
)


class _CounterLike(Protocol):
    @property
    def value(self) -> Sequence[int]: ...

    def increment(self) -> None: ...


class AES:
    """The block cipher itself, FIPS 197, for one block at a time.

    Args:
        key: 16, 24 or 32 bytes.

    Raises:
        ValueError: The key has another size.
    """

    def __init__(self, key: Key) -> None:
        self._engine = Engine(key)

    def encrypt(self, plaintext: Sequence[int]) -> List[int]:
        """Encrypt a block.

        Args:
            plaintext: 16 byte values, as ``bytes``, a list or any other sequence.

        Returns:
            A new list of 16 byte values, which the caller may change.

        Raises:
            ValueError: ``plaintext`` does not have 16 values from 0 to 255.
        """
        return list(self._engine.encrypt_block(_block(plaintext)))

    def decrypt(self, ciphertext: Sequence[int]) -> List[int]:
        """Decrypt a block. Input, result and errors are like those of ``encrypt``."""
        return list(self._engine.decrypt_block(_block(ciphertext)))


class Counter:
    """The counter block of CTR mode, a 128-bit big-endian number.

    ``Counter()`` always starts at 1. Messages that share a key need starts of their own, far enough
    apart that no counter block is used twice. To count in another way, override ``increment`` in a
    subclass.

    Args:
        initial_value: The first counter block, modulo 2**128.
    """

    def __init__(self, initial_value: int = 1) -> None:
        self._counter = list((initial_value & COUNTER_LIMIT - 1).to_bytes(BLOCK_BYTES, "big"))

    @property
    def value(self) -> List[int]:
        """The 16 bytes of the current counter block. ``increment`` changes this list."""
        return self._counter

    def increment(self) -> None:
        """Go to the next counter block. The one after 2**128 - 1 is 0."""
        self._advance(1)

    def _advance(self, blocks: int) -> None:
        number = (int.from_bytes(self._counter, "big") + blocks) % COUNTER_LIMIT
        self._counter[:] = number.to_bytes(BLOCK_BYTES, "big")


# Kept to notice when someone replaces the method on the class or on one counter.
_COUNTER_INCREMENT = Counter.increment


class AESBlockModeOfOperation:
    """Base class of the modes, and of any mode written outside this package.

    A subclass implements ``encrypt`` and ``decrypt`` and finds the cipher in ``self._aes``.

    Args:
        key: 16, 24 or 32 bytes.

    Raises:
        ValueError: The key has another size.
    """

    def __init__(self, key: Key) -> None:
        self._aes = AES(key)

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt data. Subclasses implement this."""
        raise ValueError("not implemented")

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt data. Subclasses implement this."""
        raise ValueError("not implemented")


class AESStreamModeOfOperation(AESBlockModeOfOperation):
    """Base class of the modes that take data of any length."""


class AESModeOfOperationECB(AESBlockModeOfOperation):
    """Electronic codebook, SP 800-38A section 6.1.

    Every block is encrypted on its own, so equal blocks of plaintext give equal blocks of
    ciphertext. A call takes any number of whole blocks.

    Args:
        key: 16, 24 or 32 bytes.

    Raises:
        ValueError: The key has another size.
    """

    name = "Electronic Codebook (ECB)"

    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt whole blocks.

        Raises:
            ValueError: ``plaintext`` is empty or not a multiple of 16 bytes.
        """
        return self._aes._engine.encrypt_blocks(_whole_blocks(plaintext, "plaintext"))

    def decrypt(self, ciphertext: _Bufferable) -> bytes:
        """Decrypt whole blocks.

        Raises:
            ValueError: ``ciphertext`` is empty or not a multiple of 16 bytes.
        """
        return self._aes._engine.decrypt_blocks(_whole_blocks(ciphertext, "ciphertext"))


class AESModeOfOperationCBC(AESBlockModeOfOperation):
    """Cipher block chaining, SP 800-38A section 6.2.

    A call takes any number of whole blocks and continues where the last one stopped.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new and unpredictable for every message.

    Raises:
        ValueError: There is no IV, or the key or the IV has another size.
    """

    name = "Cipher-Block Chaining (CBC)"

    def __init__(self, key: Key, iv: Optional[_Bufferable] = None) -> None:
        if iv is None:
            raise ValueError(_MISSING_IV.format("CBC"))
        self._last_cipherblock = _checked_iv(iv)
        super().__init__(key)

    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt whole blocks.

        Raises:
            ValueError: ``plaintext`` is empty or not a multiple of 16 bytes.
        """
        ciphertext = self._aes._engine.cbc_encrypt(
            _whole_blocks(plaintext, "plaintext"), self._last_cipherblock
        )
        self._last_cipherblock = ciphertext[-BLOCK_BYTES:]
        return ciphertext

    def decrypt(self, ciphertext: _Bufferable) -> bytes:
        """Decrypt whole blocks.

        Raises:
            ValueError: ``ciphertext`` is empty or not a multiple of 16 bytes.
        """
        blocks = _whole_blocks(ciphertext, "ciphertext")
        previous = self._last_cipherblock + blocks[:-BLOCK_BYTES]
        self._last_cipherblock = blocks[-BLOCK_BYTES:]
        return xor_bytes(self._aes._engine.decrypt_blocks(blocks), previous)


class _KeystreamMode(AESStreamModeOfOperation):
    """A mode that XORs data with keystream and keeps what a call leaves over for the next one."""

    def __init__(self, key: Key) -> None:
        super().__init__(key)
        self._keystream = b""

    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt data of any length."""
        data = to_bufferable(plaintext)
        missing = len(data) - len(self._keystream)
        if missing > 0:
            self._add_keystream((missing + BLOCK_BYTES - 1) // BLOCK_BYTES)
        ciphertext = xor_bytes(data, self._keystream[: len(data)])
        self._keystream = self._keystream[len(data) :]
        return ciphertext

    def _add_keystream(self, blocks: int) -> None:
        raise NotImplementedError


class AESModeOfOperationCTR(_KeystreamMode):
    """Counter mode, SP 800-38A section 6.5.

    A call takes data of any length and continues where the last one stopped. No two blocks
    encrypted with one key may have the same counter block, across all messages.

    Args:
        key: 16, 24 or 32 bytes.
        counter: A ``Counter``, or another object with ``value``, the 16 bytes of the current
            counter block, and ``increment()``. It moves on by one for every block used.
        iv: The first counter block as 16 bytes, in place of ``counter``.

    Raises:
        ValueError: The key or the IV has another size, or there is an IV as well as a counter.
            With neither of them, the first call to ``encrypt`` or ``decrypt`` raises it.
    """

    name = "Counter (CTR)"

    def __init__(
        self,
        key: Key,
        counter: Optional[_CounterLike] = None,
        *,
        iv: Optional[_Bufferable] = None,
    ) -> None:
        super().__init__(key)
        if iv is not None:
            if counter is not None:
                raise ValueError("pass a counter or an iv, not both")
            counter = Counter(int.from_bytes(_checked_iv(iv), "big"))
        elif counter is None:
            # Telethon creates the mode without a counter and then sets mode._counter._counter, so
            # an empty counter stands for a missing one until the first call.
            counter = Counter()
            counter.value.clear()
        self._counter = counter

    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt data of any length.

        Raises:
            ValueError: The mode has neither a counter nor an IV.
        """
        if type(self._counter) is Counter and not self._counter.value:
            raise ValueError(_MISSING_COUNTER)
        return super().encrypt(plaintext)

    def decrypt(self, crypttext: _Bufferable) -> bytes:
        """Decrypt data of any length, which is the same operation as ``encrypt``."""
        return self.encrypt(crypttext)

    def _add_keystream(self, blocks: int) -> None:
        increment = getattr(self._counter.increment, "__func__", None)
        if type(self._counter) is Counter and increment is _COUNTER_INCREMENT:
            start = int.from_bytes(_block(self._counter.value), "big")
            self._keystream += self._aes._engine.ctr_keystream(start, blocks)
            self._counter._advance(blocks)
            return
        # Any other counter may count in its own way, so it has to give every block itself.
        counter_blocks = []
        try:
            for _ in range(blocks):
                counter_blocks.append(_block(self._counter.value))
                self._counter.increment()
        finally:
            # A counter may raise when it runs out. The blocks it gave until then are used up.
            self._keystream += self._aes._engine.encrypt_blocks(b"".join(counter_blocks))


def _checked_iv(iv: _Bufferable) -> bytes:
    block = to_bufferable(iv)
    if len(block) != BLOCK_BYTES:
        raise ValueError("initialization vector must be 16 bytes")
    return block


def _whole_blocks(data: _Bufferable, name: str) -> bytes:
    blocks = to_bufferable(data)
    if not blocks or len(blocks) % BLOCK_BYTES:
        raise ValueError(f"{name} block must be 16 bytes")
    return blocks


def _block(values: Sequence[int]) -> bytes:
    if len(values) != BLOCK_BYTES:
        raise ValueError("wrong block length")
    # bytes() alone would copy the memory of an array with wider items instead of its values.
    return bytes(list(values))
