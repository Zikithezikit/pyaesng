# pyaesng

AES in pure Python with the API of [pyaes](https://pypi.org/project/pyaes/) 1.6.1. Replace the word `pyaes` with `pyaesng` in a project and it gets the same bytes, 2 to 23 times as fast on CPython. It runs on Python 3.8 and newer and needs nothing outside the standard library.

pyaesng is an independent project, not affiliated with pyaes or its author. The package shares no code with it: the cipher is written from FIPS 197 and the modes from NIST SP 800-38A.

## When to use cryptography instead

If you can install [cryptography](https://pypi.org/project/cryptography/), use that. It calls OpenSSL, which does AES-CTR at about 4 GB/s on the machine used below, 350 times as fast as pyaesng, and it has authenticated modes such as AES-GCM. The modes here don't notice when a ciphertext was changed. pyaesng is for code that already uses pyaes and for places where a compiled package can't be installed.

## Install

```bash
pip install pyaesng
```

## Switching from pyaes

Rename the import. Every call that is valid in pyaes returns the same bytes, except for the [deliberate changes](#deliberate-changes) below.

```python
>>> import os
>>> import pyaesng
>>> key = os.urandom(32)
>>> iv = os.urandom(16)
>>> encrypter = pyaesng.Encrypter(pyaesng.AESModeOfOperationCBC(key, iv))
>>> ciphertext = encrypter.feed(b"a message of any length") + encrypter.feed()
>>> decrypter = pyaesng.Decrypter(pyaesng.AESModeOfOperationCBC(key, iv))
>>> decrypter.feed(ciphertext) + decrypter.feed()
b'a message of any length'

```

A library that imports pyaes itself can get pyaesng without a change to its code. Call `install_as_pyaes()` before you import the library:

```python
import pyaesng

pyaesng.install_as_pyaes()

import telethon
```

After that, `import pyaes` and its submodules `pyaes.aes`, `pyaes.blockfeeder` and `pyaes.util` give the modules of pyaesng. If the real pyaes was imported before, the call raises a `RuntimeError`.

Some things work that pyaes refuses:

- ECB and CBC take one or more whole blocks per call. pyaes takes exactly one.
- Data and IVs can be a `bytearray` or a `memoryview`.
- CTR takes `iv=`, the first counter block as 16 bytes, in place of a `Counter`.

```python
>>> ecb = pyaesng.AESModeOfOperationECB(key)
>>> len(ecb.encrypt(bytearray(64)))
64
>>> iv = os.urandom(16)
>>> ciphertext = pyaesng.AESModeOfOperationCTR(key, iv=iv).encrypt(b"attack at dawn")
>>> counter = pyaesng.Counter(int.from_bytes(iv, "big"))
>>> pyaesng.AESModeOfOperationCTR(key, counter).decrypt(memoryview(ciphertext))
b'attack at dawn'

```

As in pyaes, a mode object keeps its place between calls, and `encrypt` and `decrypt` share it. Decrypting with the object that encrypted gives garbage, so make a new one:

```python
>>> cbc = pyaesng.AESModeOfOperationCBC(key, iv)
>>> ciphertext = cbc.encrypt(bytes(32))
>>> cbc.decrypt(ciphertext) == bytes(32)
False
>>> pyaesng.AESModeOfOperationCBC(key, iv).decrypt(ciphertext) == bytes(32)
True

```

## Deliberate changes

pyaesng raises an error in these cases, where pyaes goes on without a word:

| Case | pyaes | pyaesng |
| --- | --- | --- |
| CTR without a counter | uses `Counter(1)`, so every message gets the same keystream | `ValueError` at the first `encrypt` or `decrypt` |
| CBC or OFB without an IV | uses 16 zero bytes | `ValueError` in the constructor |
| The last padding byte is 0 | returns empty data | `ValueError: invalid padding byte` |
| The padding bytes don't match | cuts them off anyway | `ValueError: invalid padding byte` |
| CFB `segment_size` above 16 or below 0 | loses data | `ValueError` in the constructor |
| A character above 255 in a `str` for ECB or CBC or in an IV, or a value outside 0 to 255 in a block for `AES.encrypt` | encrypts something else | `ValueError` |

Where pyaes raises a bare `Exception`, pyaesng raises a `ValueError` with the same text.

The lookup tables that pyaes keeps on its `AES` class (`AES.S`, `AES.T1` and so on) are gone. So are the private attributes, except `_aes` on the modes and `_counter` on CTR mode and `Counter`. `append_PKCS7_padding` returns `bytes` when it gets a `bytearray`. The stream helpers read 64 KB at a time instead of 8, which doesn't change their output.

Data written with the old defaults can still be read. The error messages say how:

```python
>>> pyaesng.AESModeOfOperationCBC(key)
Traceback (most recent call last):
  ...
ValueError: CBC needs a 16-byte iv. pyaes silently used zeros; pass iv=bytes(16) to read data encrypted that way.
>>> old_cbc = pyaesng.AESModeOfOperationCBC(key, iv=bytes(16))
>>> old_ctr = pyaesng.AESModeOfOperationCTR(key, counter=pyaesng.Counter(1))

```

If the padding of old data is wrong, decrypt it with `padding=pyaesng.PADDING_NONE` and look at the last block yourself.

## Speed

AES-256 on an Intel Core i7-7700, Linux, CPython 3.13.15:

| Operation | pyaes 1.6.1 | pyaesng | Gain |
| --- | ---: | ---: | ---: |
| AES.encrypt, one block per call | 0.51 MB/s | 1.16 MB/s | 2.3x |
| IGE encryption, Telethon's loop | 0.49 MB/s | 1.04 MB/s | 2.1x |
| CTR, 1 KB | 0.50 MB/s | 3.35 MB/s | 6.7x |
| CTR, 16 KB | 0.51 MB/s | 9.49 MB/s | 18.7x |
| CTR, 512 KB | 0.50 MB/s | 11.68 MB/s | 23.2x |
| ECB decryption, 16 KB | 0.55 MB/s | 8.54 MB/s | 15.7x |
| ECB decryption, 512 KB | 0.53 MB/s | 10.26 MB/s | 19.3x |
| CBC decryption, 16 KB | 0.53 MB/s | 8.23 MB/s | 15.6x |
| CBC decryption, 512 KB | 0.53 MB/s | 9.84 MB/s | 18.7x |
| CBC encryption, 16 KB | 0.50 MB/s | 1.27 MB/s | 2.5x |

The rows with a message size make a new mode object for every message, so they include the key setup. To measure it on your machine:

```bash
pip install -e . pyaes==1.6.1
python benchmarks/bench.py
```

CTR, ECB and the decryption of CBC and CFB work on up to 1,024 blocks at once. The bits of the blocks are spread over eight large integers, and SubBytes is a circuit of AND and XOR on those. CBC, OFB and CFB encryption need each block before they can start the next, so they go one block at a time through lookup tables.

A mode object keeps the round keys it has prepared for large batches, up to 380 KB. pyaes needs about 7 KB.

On PyPy everything goes through the tables, which its JIT compiles to machine code. There pyaesng is 1.4 to 3 times as fast as pyaes in the same benchmark.

## Side channels

pyaesng is not constant time. The tables are indexed by bytes that depend on the key, and how long a lookup takes depends on the CPU cache, so another process on the same machine may be able to work out the key. The bitsliced path has no such lookups, but Python makes no promise about the timing of its integers either. If that matters where your code runs, use cryptography.

## License

MIT, see [LICENSE](https://github.com/Zikithezikit/pyaesng/blob/main/LICENSE). The test files from pyaes in `tests/upstream` and the test vectors in `tests/vectors` have their own licenses, which are named there.
