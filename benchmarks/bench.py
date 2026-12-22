"""Time pyaesng and pyaes 1.6.1 side by side and print a Markdown table.

    pip install -e . pyaes==1.6.1
    python benchmarks/bench.py

Before a row is timed, both libraries have to return the same bytes for it. The mode rows make a
new mode object for every message, so they include the key setup. ECB and CBC of pyaes get 16 bytes
per call, which is all they take.
"""

import os
import platform
import timeit
from types import ModuleType
from typing import Callable, List, Tuple

import pyaes

import pyaesng

BLOCK_BYTES = 16
AES_256_KEY_BYTES = 32
KB = 1024
MB = 10**6
KEY = os.urandom(AES_256_KEY_BYTES)
IV = os.urandom(BLOCK_BYTES)
IGE_IV = os.urandom(2 * BLOCK_BYTES)
COUNTER_START = int.from_bytes(os.urandom(BLOCK_BYTES), "big")
PYAES_RUNS = 3
PYAESNG_RUNS = 7

Operation = Callable[[ModuleType, bytes], bytes]


def in_blocks(library: ModuleType, method: Callable[[bytes], bytes], data: bytes) -> bytes:
    if library is pyaesng:
        return method(data)
    return b"".join(
        method(data[start : start + BLOCK_BYTES]) for start in range(0, len(data), BLOCK_BYTES)
    )


def block_by_block(library: ModuleType, data: bytes) -> bytes:
    cipher = library.AES(KEY)
    return b"".join(
        bytes(cipher.encrypt(data[start : start + BLOCK_BYTES]))
        for start in range(0, len(data), BLOCK_BYTES)
    )


def ige_encrypt(library: ModuleType, data: bytes) -> bytes:
    """The loop Telethon falls back to when it finds no compiled library."""
    cipher = library.AES(KEY)
    last_ciphertext = list(IGE_IV[:BLOCK_BYTES])
    last_plaintext = IGE_IV[BLOCK_BYTES:]
    ciphertext: List[int] = []
    for start in range(0, len(data), BLOCK_BYTES):
        plaintext = data[start : start + BLOCK_BYTES]
        block = cipher.encrypt([p ^ c for p, c in zip(plaintext, last_ciphertext)])
        last_ciphertext = [b ^ p for b, p in zip(block, last_plaintext)]
        last_plaintext = plaintext
        ciphertext.extend(last_ciphertext)
    return bytes(ciphertext)


def ctr(library: ModuleType, data: bytes) -> bytes:
    return library.AESModeOfOperationCTR(KEY, library.Counter(COUNTER_START)).encrypt(data)  # type: ignore[no-any-return]


def ecb_decrypt(library: ModuleType, data: bytes) -> bytes:
    return in_blocks(library, library.AESModeOfOperationECB(KEY).decrypt, data)


def cbc_decrypt(library: ModuleType, data: bytes) -> bytes:
    return in_blocks(library, library.AESModeOfOperationCBC(KEY, IV).decrypt, data)


def cbc_encrypt(library: ModuleType, data: bytes) -> bytes:
    return in_blocks(library, library.AESModeOfOperationCBC(KEY, IV).encrypt, data)


ROWS: List[Tuple[str, Operation, int]] = [
    ("AES.encrypt, one block per call", block_by_block, 16 * KB),
    ("IGE encryption, Telethon's loop", ige_encrypt, 16 * KB),
    ("CTR, 1 KB", ctr, KB),
    ("CTR, 16 KB", ctr, 16 * KB),
    ("CTR, 512 KB", ctr, 512 * KB),
    ("ECB decryption, 16 KB", ecb_decrypt, 16 * KB),
    ("ECB decryption, 512 KB", ecb_decrypt, 512 * KB),
    ("CBC decryption, 16 KB", cbc_decrypt, 16 * KB),
    ("CBC decryption, 512 KB", cbc_decrypt, 512 * KB),
    ("CBC encryption, 16 KB", cbc_encrypt, 16 * KB),
]


def speed(operation: Operation, library: ModuleType, data: bytes, runs: int) -> float:
    """MB/s in the best of several runs."""
    timer = timeit.Timer(lambda: operation(library, data))
    number, _ = timer.autorange()
    return len(data) * number / min(timer.repeat(runs, number)) / MB


def main() -> None:
    print(platform.python_implementation(), platform.python_version())
    print()
    print("| Operation | pyaes 1.6.1 | pyaesng | Gain |")
    print("| --- | ---: | ---: | ---: |")
    for label, operation, size in ROWS:
        data = os.urandom(size)
        if operation(pyaes, data) != operation(pyaesng, data):
            raise SystemExit(f"{label}: pyaes and pyaesng return different bytes")
        old = speed(operation, pyaes, data, PYAES_RUNS)
        new = speed(operation, pyaesng, data, PYAESNG_RUNS)
        print(f"| {label} | {old:.2f} MB/s | {new:.2f} MB/s | {new / old:.1f}x |")


if __name__ == "__main__":
    main()
