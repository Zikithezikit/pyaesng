# Moving from the pyaes names

Code written for pyaes runs on pyaesng once the word `pyaes` is replaced by `pyaesng`, in the requirements too. Only a pin to an older version, such as `pyaes==1.6.0`, has to become `pyaesng==1.6.1`.

The old names do what they do in pyaes, but they are deprecated. Each has a new name that reads and writes the same data.

## The warning

The first `AES` or `AESModeOfOperation...` object of a program gives one `PyaesDeprecationWarning`, at your line:

```text
app.py:4: PyaesDeprecationWarning: the pyaes names (AES, AESModeOfOperationCBC, Encrypter, ...) keep working in pyaesng, but they are deprecated. The new names read and write the same data: https://github.com/Zikithezikit/pyaesng/blob/main/docs/migration.md
  mode = pyaesng.AESModeOfOperationCTR(key, pyaesng.Counter(1))
```

Python shows it only if that line is in `__main__`, as with every `DeprecationWarning`. pytest lists it after the tests.

To find all of these objects, make the warning an error. Then each of them raises, not only the first:

```bash
python -W "error:the pyaes names:DeprecationWarning" app.py
pytest -W error::pyaesng.PyaesDeprecationWarning
```

`Counter` and the padding functions don't warn. To find them too, search for the names:

```bash
grep -rnE "AES\(|AESModes?OfOperation|Counter|Encrypter|Decrypter|_stream|PKCS7" --include="*.py" .
```

CTR without a counter, and CBC or OFB without an iv, also give a `RuntimeWarning`, which Python shows by default. They start from the same place every time, as in pyaes, and that is only safe for one message per key.

To silence the deprecation in code:

```python
import warnings

import pyaesng

warnings.filterwarnings("ignore", category=pyaesng.PyaesDeprecationWarning)
```

And in pytest, in `pyproject.toml`:

```toml
[tool.pytest.ini_options]
filterwarnings = ["ignore::pyaesng.PyaesDeprecationWarning"]
```

## The new names

Every row gives the same bytes. The new names take `bytes`, `bytearray` or `memoryview`, never `str`, and return `bytes`.

| pyaes | pyaesng |
| --- | --- |
| `Encrypter(AESModeOfOperationCBC(key, iv))` | `encrypt_cbc(data, key, iv)` |
| `Decrypter(AESModeOfOperationCBC(key, iv))` | `decrypt_cbc(data, key, iv)` |
| `Encrypter(AESModeOfOperationECB(key))` | `ECB(key).encrypt(pad(data))` |
| `Decrypter(AESModeOfOperationECB(key))` | `unpad(ECB(key).decrypt(data))` |
| `encrypt_stream(AESModeOfOperationCBC(key, iv), source, target)` | [CBC files in pieces](#cbc-files-in-pieces) |
| `AESModeOfOperationECB(key)`, `...CBC(key, iv)`, `...OFB(key, iv)` | `ECB(key)`, `CBC(key, iv)`, `OFB(key, iv)` |
| `AESModeOfOperationCTR(key, Counter(n))` | `CTR(key, n.to_bytes(16, "big"))` |
| `AESModeOfOperationCTR(key, counter)`, a counter of your own | [A counter of your own](#a-counter-of-your-own) |
| `AESModeOfOperationCFB(key, iv)` | `CFB(key, iv, segment_bytes=1)` |
| `AESModeOfOperationCFB(key, iv, segment_size=n)` | `CFB(key, iv, segment_bytes=n)` |
| `AES(key).encrypt(block)`, a list of 16 ints in and out | `list(ECB(key).encrypt(bytes(block)))` |
| `append_PKCS7_padding(data)`, `strip_PKCS7_padding(data)` | `pad(data)`, `unpad(data)` |
| No iv, pyaes used 16 zero bytes | `bytes(16)` as the iv |
| No counter, pyaes used `Counter(1)` | `CTR(key, (1).to_bytes(16, "big"))` |
| IGE written on top of `AES` | `encrypt_ige(data, key, iv)`, `decrypt_ige(data, key, iv)`, a 32-byte iv |
| `"text"` as data or iv | [Text](#text) |

A feeder around a CTR, OFB or CFB mode gives what one `encrypt` or `decrypt` of the new class gives. With `padding=PADDING_NONE`, leave out `pad` and `unpad`.

The classes go on where the last call stopped, and one object either encrypts or decrypts. Make one for each direction, as pyaes needed too.

The new names are strict. `decrypt_cbc` and `unpad` check every byte of the padding, where pyaes looks at the last one only. Every error is a `pyaesng.AESError`. The ones for a wrong size or a wrong padding are also a `ValueError`, so `except ValueError` keeps working.

## CBC files in pieces

What `encrypt_stream` and `decrypt_stream` do for CBC.

```python
import io
import os

import pyaesng

CHUNK_BYTES = 64 * 1024


def encrypt_file(source, target, key, iv):
    cipher = pyaesng.CBC(key, iv)
    rest = b""
    while chunk := source.read(CHUNK_BYTES):
        rest += chunk
        whole = len(rest) // 16 * 16
        target.write(cipher.encrypt(rest[:whole]))
        rest = rest[whole:]
    target.write(cipher.encrypt(pyaesng.pad(rest)))


def decrypt_file(source, target, key, iv):
    cipher = pyaesng.CBC(key, iv)
    rest = b""
    while chunk := source.read(CHUNK_BYTES):
        rest += chunk
        # The last block has the padding, so it waits for the end.
        whole = (len(rest) - 1) // 16 * 16
        target.write(cipher.decrypt(rest[:whole]))
        rest = rest[whole:]
    target.write(pyaesng.unpad(cipher.decrypt(rest)))


key, iv = pyaesng.generate_key(), os.urandom(16)
encrypted, decrypted = io.BytesIO(), io.BytesIO()
encrypt_file(io.BytesIO(b"a long file" * 10000), encrypted, key, iv)
encrypted.seek(0)
decrypt_file(encrypted, decrypted, key, iv)
print(decrypted.getvalue() == b"a long file" * 10000)  # True
```

## A counter of your own

pyaes took any object with `value` and `increment()` as a counter. The new `CTR` counts the whole block up by one. For anything else, encrypt the counter blocks with `ECB` and XOR them with the data. This one starts with an 8-byte nonce and counts little-endian in the last 8 bytes:

```python
import os

import pyaesng


def counter_blocks(nonce, count):
    return b"".join(nonce + number.to_bytes(8, "little") for number in range(count))


def crypt(data, key, nonce):
    keystream = pyaesng.ECB(key).encrypt(counter_blocks(nonce, (len(data) + 15) // 16))
    return bytes(byte ^ stream_byte for byte, stream_byte in zip(data, keystream))


key, nonce = pyaesng.generate_key(), os.urandom(8)
ciphertext = crypt(b"attack at dawn", key, nonce)
print(crypt(ciphertext, key, nonce))  # b'attack at dawn'
```

`crypt` decrypts too.

## Text

pyaes took a `str` as data, and as the iv of CBC and OFB, with one byte per character. That is Latin-1. The new names take bytes only. Encode with Latin-1 to get the same bytes:

```python
import os

import pyaesng

key, iv = pyaesng.generate_key(), os.urandom(16)
ciphertext = pyaesng.encrypt_cbc("attack at dawn".encode("latin-1"), key, iv)
print(pyaesng.decrypt_cbc(ciphertext, key, iv).decode("latin-1"))  # attack at dawn
```

For ASCII, `text.encode()` gives the same bytes. For other text it gives UTF-8, which pyaes did not write.

## Where the old names differ from pyaes

They raise a `ValueError` where pyaes loses or changes data without a word:

- The last byte of the padding is 0. pyaes drops the last block, and `strip_PKCS7_padding` returns nothing at all.
- A CFB `segment_size` above 16 or below 0. pyaes drops data.
- A character above 255 in a `str`, or a number that is not a byte. pyaes encrypts something else.

Smaller differences:

- What pyaes raises as a bare `Exception` is a `ValueError` with the same text.
- Of the private attributes only `_aes` and `_counter` work as in pyaes. The tables on the class, such as `AES.S`, are gone.
- `from pyaesng import *` also brings the new names. They replace an `encrypt` or a `pad` of your own that was there before.
- `blockfeeder.BLOCK_SIZE`, the amount that the stream functions read at a time, is 65536 and not 8192.
- `VERSION` is the version of pyaesng.
