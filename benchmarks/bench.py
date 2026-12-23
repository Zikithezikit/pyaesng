"""Time pyaesng and pyaes 1.6.1 side by side and print a Markdown table.

    pip install -e . pyaes==1.6.1
    python benchmarks/bench.py

With --chart it also draws the columns in the README and saves them as benchmarks/speed.svg.

Before a row is timed, both libraries have to return the same bytes for it. The mode rows make a
new mode object for every message, so they include the key setup. ECB and CBC of pyaes get 16 bytes
per call, which is all they take.
"""

import argparse
import os
import platform
import timeit
import warnings
from pathlib import Path
from types import ModuleType
from typing import Callable, List, Tuple

import pyaes

import pyaesng
from chart import Speeds, draw

BLOCK_BYTES = 16
AES_256_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
KB = 1024
MB = 10**6
KEY = os.urandom(AES_256_KEY_BYTES)
IV = os.urandom(BLOCK_BYTES)
IGE_IV = os.urandom(2 * BLOCK_BYTES)
GCM_NONCE = os.urandom(GCM_NONCE_BYTES)
COUNTER_START = int.from_bytes(os.urandom(BLOCK_BYTES), "big")
PYAES_RUNS = 3
PYAESNG_RUNS = 7
CHART = Path(__file__).with_name("speed.svg")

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


def direct_ige_encrypt(library: ModuleType, data: bytes) -> bytes:
    if library is pyaesng:
        return pyaesng.encrypt_ige(data, KEY, IGE_IV)
    return ige_encrypt(library, data)


def ctr(library: ModuleType, data: bytes) -> bytes:
    return library.AESModeOfOperationCTR(KEY, library.Counter(COUNTER_START)).encrypt(data)  # type: ignore[no-any-return]


def cbc_decrypt(library: ModuleType, data: bytes) -> bytes:
    return in_blocks(library, library.AESModeOfOperationCBC(KEY, IV).decrypt, data)


def cbc_encrypt(library: ModuleType, data: bytes) -> bytes:
    return in_blocks(library, library.AESModeOfOperationCBC(KEY, IV).encrypt, data)


def gcm_encrypt(_: ModuleType, data: bytes) -> bytes:
    return pyaesng.AESGCM(KEY).encrypt(GCM_NONCE, data, None)


ROWS: List[Tuple[str, str, Operation, int]] = [
    ("Telethon", "IGE loop", ige_encrypt, 16 * KB),
    ("AES", "one block", block_by_block, 16 * KB),
    ("IGE", "encrypt_ige", direct_ige_encrypt, 16 * KB),
    ("CBC encrypt", "16 KB", cbc_encrypt, 16 * KB),
    ("CTR", "1 KB", ctr, KB),
    ("CTR", "16 KB", ctr, 16 * KB),
    ("CBC decrypt", "512 KB", cbc_decrypt, 512 * KB),
    ("CTR", "512 KB", ctr, 512 * KB),
]


def speed(operation: Operation, library: ModuleType, data: bytes, runs: int) -> float:
    """MB/s in the best of several runs."""
    timer = timeit.Timer(lambda: operation(library, data))
    number, _ = timer.autorange()
    return len(data) * number / min(timer.repeat(runs, number)) / MB


def main() -> None:
    warnings.filterwarnings("ignore", category=pyaesng.PyaesDeprecationWarning)
    parser = argparse.ArgumentParser(description="Compare the speed of pyaesng and pyaes.")
    parser.add_argument("--chart", action="store_true", help=f"also draw {CHART.name}")
    with_chart = parser.parse_args().chart
    measured = []
    print(platform.python_implementation(), platform.python_version())
    print()
    print("| Operation | pyaes 1.6.1 | pyaesng | Gain |")
    print("| --- | ---: | ---: | ---: |")
    for name, detail, operation, size in ROWS:
        data = os.urandom(size)
        if operation(pyaes, data) != operation(pyaesng, data):
            raise SystemExit(f"{name}, {detail}: pyaes and pyaesng return different bytes")
        old = speed(operation, pyaes, data, PYAES_RUNS)
        new = speed(operation, pyaesng, data, PYAESNG_RUNS)
        measured.append(Speeds(name, detail, old, new))
        print(f"| {name}, {detail} | {old:.2f} MB/s | {new:.2f} MB/s | {new / old:.1f}x |")
    for size in (16 * KB, 512 * KB):
        new = speed(gcm_encrypt, pyaesng, os.urandom(size), PYAESNG_RUNS)
        print(f"| AES-GCM encrypt, {size // KB} KB | not available | {new:.2f} MB/s | |")
    if with_chart:
        CHART.write_text(draw(measured), encoding="utf-8")


if __name__ == "__main__":
    main()
