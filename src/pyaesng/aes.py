"""The AES block cipher and the ECB, CBC, CFB, OFB and CTR modes of operation.

None of the modes notices when a ciphertext was changed. ``pyaesng.encrypt`` does.
"""

from typing import Dict, List, Optional, Protocol, Sequence

from ._engine import COUNTER_LIMIT, Engine, KeystreamMode
from ._schedule import BLOCK_BYTES, Key
from ._warn import warn_about_pyaes_names, warn_caller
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
    "{} without an iv uses zeros every time, as in pyaes. That is only safe for one message per "
    "key. Pass iv=os.urandom(16) and send it along, or iv=bytes(16) to keep the zeros"
)
_MISSING_COUNTER = (
    "CTR without a counter starts at 1 every time, as in pyaes. That is only safe for one message "
    "per key. Pass iv=os.urandom(16) and send it along, or counter=Counter(1) to keep it"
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
        warn_about_pyaes_names()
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
        iv: 16 bytes, new and unpredictable for every message. Without one it is 16 zero bytes,
            with a ``RuntimeWarning``.

    Raises:
        ValueError: The key or the IV has another size.
    """

    name = "Cipher-Block Chaining (CBC)"

    def __init__(self, key: Key, iv: Optional[_Bufferable] = None) -> None:
        self._last_cipherblock = _iv_or_zeros(iv, "CBC")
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
        plaintext = self._aes._engine.cbc_decrypt(blocks, self._last_cipherblock)
        self._last_cipherblock = blocks[-BLOCK_BYTES:]
        return plaintext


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
        if len(data) % self.segment_bytes:
            raise ValueError("plaintext block must be a multiple of segment_size")
        ciphertext = self._aes._engine.cfb_encrypt(data, self._shift_register, self.segment_bytes)
        self._shift_register = (self._shift_register + ciphertext)[-BLOCK_BYTES:]
        return ciphertext

    def decrypt(self, ciphertext: _Bufferable) -> bytes:
        """Decrypt whole segments.

        Raises:
            ValueError: ``ciphertext`` is not a multiple of the segment size.
        """
        data = to_bufferable(ciphertext)
        if len(data) % self.segment_bytes:
            raise ValueError("ciphertext block must be a multiple of segment_size")
        plaintext = self._aes._engine.cfb_decrypt(data, self._shift_register, self.segment_bytes)
        self._shift_register = (self._shift_register + data)[-BLOCK_BYTES:]
        return plaintext


class _KeystreamMode(AESStreamModeOfOperation, KeystreamMode):
    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt data of any length."""
        return self._xor_keystream(to_bufferable(plaintext))


class AESModeOfOperationOFB(_KeystreamMode):
    """Output feedback, SP 800-38A section 6.4.

    A call takes data of any length and continues where the last one stopped.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes, new for every message. Without one it is 16 zero bytes, with a
            ``RuntimeWarning``.

    Raises:
        ValueError: The key or the IV has another size.
    """

    name = "Output Feedback (OFB)"

    def __init__(self, key: Key, iv: Optional[_Bufferable] = None) -> None:
        self._last_output_block = _iv_or_zeros(iv, "OFB")
        super().__init__(key)

    def decrypt(self, ciphertext: _Bufferable) -> bytes:
        """Decrypt data of any length, which is the same operation as ``encrypt``."""
        return self.encrypt(ciphertext)

    def _add_keystream(self, blocks: int) -> None:
        keystream = self._aes._engine.ofb_keystream(self._last_output_block, blocks)
        # The state moves first. A call that is interrupted in between then loses keystream, and the
        # next one doesn't use it again.
        self._last_output_block = keystream[-BLOCK_BYTES:]
        self._keystream += keystream


class AESModeOfOperationCTR(_KeystreamMode):
    """Counter mode, SP 800-38A section 6.5.

    A call takes data of any length and continues where the last one stopped. No two blocks
    encrypted with one key may have the same counter block, across all messages.

    Args:
        key: 16, 24 or 32 bytes.
        counter: A ``Counter``, or another object with ``value``, the 16 bytes of the current
            counter block, and ``increment()``. It moves on by one for every block used.
        iv: The first counter block as 16 bytes, in place of ``counter``.

    With neither of them it counts from 1, and the first call gives a ``RuntimeWarning``.

    Raises:
        ValueError: The key or the IV has another size, or there is an IV as well as a counter.
    """

    name = "Counter (CTR)"
    _counter_is_missing = False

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
            counter = Counter()
            self._counter_is_missing = True
        self._counter = counter
        # copy.copy shares this buffer and the counter, as it does in pyaes. The buffer grows in
        # place, so a copy finds the keystream that another one has drawn from the counter.
        self._keystream = bytearray()  # type: ignore[assignment]

    def encrypt(self, plaintext: _Bufferable) -> bytes:
        """Encrypt data of any length."""
        if self._counter_is_missing:
            # Telethon creates the mode without a counter and then sets mode._counter._counter.
            if self._counter.value == Counter().value:
                warn_caller(_MISSING_COUNTER, RuntimeWarning)
            self._counter_is_missing = False
        return super().encrypt(plaintext)

    def decrypt(self, crypttext: _Bufferable) -> bytes:
        """Decrypt data of any length, which is the same operation as ``encrypt``."""
        return self.encrypt(crypttext)

    def _add_keystream(self, blocks: int) -> None:
        increment = getattr(self._counter.increment, "__func__", None)
        if type(self._counter) is Counter and increment is _COUNTER_INCREMENT:
            start = int.from_bytes(_block(self._counter.value), "big")
            keystream = self._aes._engine.ctr_keystream(start, blocks)
            # See AESModeOfOperationOFB.
            self._counter._advance(blocks)
            self._keystream += keystream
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


def _iv_or_zeros(iv: Optional[_Bufferable], mode: str) -> bytes:
    if iv is None:
        warn_caller(_MISSING_IV.format(mode), RuntimeWarning)
        return bytes(BLOCK_BYTES)
    return _checked_iv(iv)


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
