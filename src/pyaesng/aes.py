"""The AES block cipher and the ECB, CBC, CFB, OFB and CTR modes of operation.

None of the modes notices when a ciphertext was changed. If that can happen, protect the ciphertext
with a MAC and check it before decrypting.
"""

from typing import Dict, List, Optional, Protocol, Sequence

from ._engine import COUNTER_LIMIT, LARGEST_BATCH, Engine, xor_bytes
from ._schedule import BLOCK_BYTES, Key
from .util import _Bufferable, append_PKCS7_padding, strip_PKCS7_padding, to_bufferable

__all__ = [
    "AES",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCFB",
    "AESModeOfOperationCTR",
    "AESModeOfOperationECB",
    "AESModeOfOperationOFB",
    "AESModesOfOperation",
    "Counter",
]

PADDING_NONE = "none"
PADDING_DEFAULT = "default"

_MISSING_IV = (
    "{} needs a 16-byte iv. pyaes silently used zeros; "
    "pass iv=bytes(16) to read data encrypted that way."
)
_MISSING_COUNTER = (
    "CTR needs a counter or iv. pyaes silently used Counter(1); "
    "pass counter=Counter(1) to read data encrypted that way."
)

# CFB decryption needs a register of 16 bytes for every segment, which may be a single byte. This
# many segments at a time keep the memory in bounds and fill the largest batch.
_CFB_WINDOW = LARGEST_BATCH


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

    A subclass implements ``encrypt`` and ``decrypt`` and finds the cipher in ``self._aes``. The
    feeders give it 16 bytes per call.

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

    def _can_consume(self, size: int) -> int:
        if type(self) in (AESModeOfOperationECB, AESModeOfOperationCBC):
            return size - size % BLOCK_BYTES
        # A mode written outside this package may count on the 16 bytes per call pyaes gives it,
        # and so may a subclass of ECB or CBC.
        return BLOCK_BYTES if size >= BLOCK_BYTES else 0

    def _final_encrypt(self, data: bytes, padding: str = PADDING_DEFAULT) -> bytes:
        if padding == PADDING_DEFAULT:
            data = append_PKCS7_padding(data)
        elif padding != PADDING_NONE:
            raise ValueError("invalid padding option")
        elif len(data) != BLOCK_BYTES:
            raise ValueError("invalid data length for final block")
        return b"".join(
            [
                self.encrypt(data[start : start + BLOCK_BYTES])
                for start in range(0, len(data), BLOCK_BYTES)
            ]
        )

    def _final_decrypt(self, data: bytes, padding: str = PADDING_DEFAULT) -> bytes:
        if padding == PADDING_DEFAULT:
            return strip_PKCS7_padding(self.decrypt(data))
        if padding != PADDING_NONE:
            raise ValueError("invalid padding option")
        if len(data) != BLOCK_BYTES:
            raise ValueError("invalid data length for final block")
        return self.decrypt(data)


class AESStreamModeOfOperation(AESBlockModeOfOperation):
    """Base class of the modes that take data of any length."""

    def _can_consume(self, size: int) -> int:
        return size

    def _final_encrypt(self, data: bytes, padding: str = PADDING_DEFAULT) -> bytes:
        if padding not in (PADDING_NONE, PADDING_DEFAULT):
            raise ValueError("invalid padding option")
        return self.encrypt(data)

    def _final_decrypt(self, data: bytes, padding: str = PADDING_DEFAULT) -> bytes:
        if padding not in (PADDING_NONE, PADDING_DEFAULT):
            raise ValueError("invalid padding option")
        return self.decrypt(data)


class AESSegmentModeOfOperation(AESStreamModeOfOperation):
    """Base class of the modes that take whole segments of ``segment_bytes`` bytes."""

    segment_bytes = BLOCK_BYTES

    def _can_consume(self, size: int) -> int:
        return size - size % self.segment_bytes

    def _final_encrypt(self, data: bytes, padding: str = PADDING_DEFAULT) -> bytes:
        return self.encrypt(self._fill_segment(data, padding))[: len(data)]

    def _final_decrypt(self, data: bytes, padding: str = PADDING_DEFAULT) -> bytes:
        return self.decrypt(self._fill_segment(data, padding))[: len(data)]

    def _fill_segment(self, data: bytes, padding: str) -> bytes:
        if padding != PADDING_DEFAULT:
            raise ValueError("invalid padding option")
        # pyaes adds a whole segment when none is missing. That moves the state of the mode, so
        # leaving it out would change what the same object encrypts next.
        return data + bytes(self.segment_bytes - len(data) % self.segment_bytes)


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


class AESModeOfOperationCFB(AESSegmentModeOfOperation):
    """Cipher feedback, SP 800-38A section 6.3, with segments of whole bytes.

    A call takes any number of whole segments and continues where the last one stopped.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new and unpredictable for every message.
        segment_size: Bytes per segment, from 1 to 16. 0 means 1, as in pyaes. Encryption runs the
            cipher once per segment, so 16 is the fastest.

    Raises:
        ValueError: The key, the IV or the segment has another size.
    """

    name = "Cipher Feedback (CFB)"

    def __init__(self, key: Key, iv: _Bufferable, segment_size: int = 1) -> None:
        self._shift_register = _checked_iv(iv)
        # pyaes takes 0 for 1.
        self.segment_bytes = segment_size or 1
        if not 1 <= self.segment_bytes <= BLOCK_BYTES:
            raise ValueError("segment_size must be from 1 to 16 bytes")
        super().__init__(key)

    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt whole segments.

        Raises:
            ValueError: ``plaintext`` is not a multiple of the segment size.
        """
        data = to_bufferable(plaintext)
        size = self.segment_bytes
        if len(data) % size:
            raise ValueError("plaintext block must be a multiple of segment_size")
        encrypt_block = self._aes._engine.encrypt_block
        register = self._shift_register
        ciphertext = []
        for start in range(0, len(data), size):
            segment = xor_bytes(data[start : start + size], encrypt_block(register)[:size])
            register = register[size:] + segment
            ciphertext.append(segment)
        self._shift_register = register
        return b"".join(ciphertext)

    def decrypt(self, ciphertext: _Bufferable) -> bytes:
        """Decrypt whole segments.

        Raises:
            ValueError: ``ciphertext`` is not a multiple of the segment size.
        """
        data = to_bufferable(ciphertext)
        size = self.segment_bytes
        if len(data) % size:
            raise ValueError("ciphertext block must be a multiple of segment_size")
        # Every shift register is 16 bytes of the IV followed by the ciphertext. They are known in
        # advance, so the cipher can take many of them in one call.
        history = self._shift_register + data
        plaintext = []
        for window in range(0, len(data), size * _CFB_WINDOW):
            segments = data[window : window + size * _CFB_WINDOW]
            registers = [
                history[start : start + BLOCK_BYTES]
                for start in range(window, window + len(segments), size)
            ]
            encrypted = self._aes._engine.encrypt_blocks(b"".join(registers))
            keystream = b"".join(
                [encrypted[start : start + size] for start in range(0, len(encrypted), BLOCK_BYTES)]
            )
            plaintext.append(xor_bytes(segments, keystream))
        self._shift_register = history[-BLOCK_BYTES:]
        return b"".join(plaintext)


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


class AESModeOfOperationOFB(_KeystreamMode):
    """Output feedback, SP 800-38A section 6.4.

    A call takes data of any length and continues where the last one stopped.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new for every message.

    Raises:
        ValueError: There is no IV, or the key or the IV has another size.
    """

    name = "Output Feedback (OFB)"

    def __init__(self, key: Key, iv: Optional[_Bufferable] = None) -> None:
        if iv is None:
            raise ValueError(_MISSING_IV.format("OFB"))
        self._last_output_block = _checked_iv(iv)
        super().__init__(key)

    def decrypt(self, ciphertext: _Bufferable) -> bytes:
        """Decrypt data of any length, which is the same operation as ``encrypt``."""
        return self.encrypt(ciphertext)

    def _add_keystream(self, blocks: int) -> None:
        self._keystream += self._aes._engine.ofb_keystream(self._last_output_block, blocks)
        self._last_output_block = self._keystream[-BLOCK_BYTES:]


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


AESModesOfOperation: Dict[str, type] = {
    "ctr": AESModeOfOperationCTR,
    "cbc": AESModeOfOperationCBC,
    "cfb": AESModeOfOperationCFB,
    "ecb": AESModeOfOperationECB,
    "ofb": AESModeOfOperationOFB,
}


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
