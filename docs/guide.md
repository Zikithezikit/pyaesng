# Guide

For scripts to run and copy from, see the [examples](../examples). If your code uses pyaes, see [moving from pyaes](migration.md).

## Keys

`generate_key()` gives you 32 random bytes. Whoever has them can read your messages, so keep them out of your code. An environment variable can hold them as text:

```python
import pyaesng

key = pyaesng.generate_key()
text = key.hex()
assert bytes.fromhex(text) == key
```

A password is not a key. [password_file.py](../examples/password_file.py) shows how to make a key from one.

## encrypt and decrypt

This is AES-GCM. `encrypt` picks a new random nonce every time, so the same message never looks the same twice. `decrypt` notices when a single bit was changed.

The result is 28 bytes longer than the message: 12 bytes of nonce, the ciphertext, 16 bytes of tag. Any other library for AES-GCM can read it.

Don't encrypt more than 2**32 messages with one key.

## Errors

Every error of the new names is a `pyaesng.AESError`.

| Error | What happened | It is also a |
| --- | --- | --- |
| `InvalidTag` | The key is wrong, or the data was changed | |
| `InvalidPaddingError` | The same, from `decrypt_cbc` and `unpad` | `ValueError` |
| `InvalidKeyError` | The key has the wrong size, or it's bytes of hex digits | `ValueError` |
| `InvalidInputError` | Something else has the wrong size | `ValueError` |
| `InvalidTypeError` | Wrong type, such as `str` for `bytes` | `TypeError` |

The first two can happen when everything in your code is right, so these are the ones to catch:

```python
import pyaesng

key = pyaesng.generate_key()
sealed = pyaesng.encrypt(b"attack at dawn", key)
try:
    pyaesng.decrypt(sealed[:-1], key)
except pyaesng.InvalidTag as error:
    print("can't read this:", error)
```

`CBC`, `ECB` and `decrypt_ige` take whole blocks. There, data that was cut short is an `InvalidInputError`.

Everything else is a mistake in the code, and the message says how to fix it:

```text
pyaesng.encrypt("attack at dawn", key)
InvalidTypeError: data must be bytes, not str. Use text.encode()

pyaesng.encrypt(b"attack at dawn", key.hex())
InvalidTypeError: key must be bytes, not str. It looks like hex, use bytes.fromhex(key)

pyaesng.CBC(key, iv).encrypt(b"attack at dawn")
InvalidInputError: data must be a multiple of 16 bytes for CBC, not 14. Use pad() before encrypting
```

## Other formats

Sometimes the other side has already chosen the format. CBC is the most common one:

```python
import os

import pyaesng

key, iv = pyaesng.generate_key(), os.urandom(16)
ciphertext = pyaesng.encrypt_cbc(b"attack at dawn", key, iv)
message = pyaesng.decrypt_cbc(ciphertext, key, iv)  # b"attack at dawn"
```

| Function | Format |
| --- | --- |
| `encrypt_cbc`, `decrypt_cbc` | CBC with PKCS#7 padding, 16-byte iv |
| `encrypt_ctr`, `decrypt_ctr` | CTR, 16-byte iv, which is the first counter block |
| `encrypt_ige`, `decrypt_ige` | IGE, Telegram's mode: whole blocks, 32-byte iv |
| `AESGCM(key)` | GCM with your own nonce and associated data, used like the class in cryptography |

Take a new random iv for every message and send it along. It isn't secret.

Only GCM notices changes. With the other formats, send a MAC of the iv and the ciphertext along. Make it with `hmac` and a second key, and check it with `hmac.compare_digest` before you decrypt.

## Data in pieces

For files that don't fit into memory there are the classes `CBC`, `CTR`, `CFB`, `OFB` and `ECB`. Each call goes on where the last one stopped:

```python
import os

import pyaesng

key, iv = pyaesng.generate_key(), os.urandom(16)
cipher = pyaesng.CTR(key, iv)
ciphertext = b"".join(cipher.encrypt(piece) for piece in [b"attack", b" at ", b"dawn"])
print(pyaesng.decrypt_ctr(ciphertext, key, iv))  # b'attack at dawn'
```

- An object either encrypts or decrypts. Make a second one for the other direction. Only `ECB` does both.
- An object remembers where it is in the message, so use it in one thread only, and not on both sides of a fork. Otherwise the same keystream can be used twice, and that gives the data away.
- `CBC` and `ECB` take whole blocks of 16 bytes. `pad` fills up the last one and `unpad` undoes that. The [migration guide](migration.md#cbc-files-in-pieces) has the code for CBC files.
- `CFB` needs `segment_bytes`. It's 16 for OpenSSL's `cfb` and 1 for its `cfb8`, which is also what pyaes does.

## Speed and safety

The chart in the README is from an Intel Core i7-7700. `python benchmarks/bench.py --chart` draws it for your machine.

[cryptography](https://pypi.org/project/cryptography/) is hundreds of times faster, because it uses the AES instructions of the processor. It is also safer: AES in pure Python takes a little more or less time depending on the key, and another program on the same machine may be able to work out the key from that.
