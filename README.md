<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/docs/assets/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/docs/assets/logo.svg" alt="pyaesng" width="400">
  </picture>
</p>

AES in pure Python. Same names and same output as [pyaes](https://pypi.org/project/pyaes/), just a lot faster, plus a simpler API for new code.

![Columns that compare the speed of pyaes and pyaesng](https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/benchmarks/speed.svg)

```bash
pip install pyaesng
```

Python 3.8 and newer, PyPy too. No dependencies.

## Encrypt a message

```python
import pyaesng

key = pyaesng.generate_key()
sealed = pyaesng.encrypt(b"attack at dawn", key)
message = pyaesng.decrypt(sealed, key)  # b"attack at dawn"
```

`encrypt` takes a new random nonce every time, and `decrypt` notices any change to the data. The result is AES-GCM that other libraries can read: 12 bytes of nonce, the ciphertext, 16 bytes of tag.

## Errors that say what to do

```text
pyaesng.encrypt("attack at dawn", key)
InvalidTypeError: data must be bytes, not str. Use text.encode()

pyaesng.encrypt(b"attack at dawn", key.hex())
InvalidTypeError: key must be bytes, not str. It looks like hex, use bytes.fromhex(key)

pyaesng.decrypt(sealed[:-1], key)
InvalidTag: wrong key, or the data was changed
```

`except pyaesng.AESError` catches them all.

## Other formats

```python
import os

import pyaesng

key, iv = pyaesng.generate_key(), os.urandom(16)
ciphertext = pyaesng.encrypt_cbc(b"attack at dawn", key, iv)
message = pyaesng.decrypt_cbc(ciphertext, key, iv)  # b"attack at dawn"
```

- `encrypt_ctr` works the same way. `encrypt_ige` is for Telegram and takes whole blocks.
- `CBC`, `CTR`, `CFB`, `OFB` and `ECB` take data in pieces.
- `AESGCM` takes your own nonce, as in cryptography.

Of these, only `AESGCM` notices changed data. With the others, check a MAC before you decrypt something that came from outside.

## Switch from pyaes

Replace the word `pyaes` with `pyaesng` in your code. In your requirements, `pyaes==1.6.1` becomes just `pyaesng`. That's it.

The old names do what they do in pyaes, and warn once that they are deprecated. The [migration guide](https://github.com/Zikithezikit/pyaesng/blob/main/docs/migration.md) shows what to write instead and how to turn the warning off.

## Good to know

- Can you install [cryptography](https://pypi.org/project/cryptography/)? Then use that. It's about 350 times faster than pyaesng.
- AES in pure Python isn't constant time. Another program on the same machine may be able to work out the key.
- pyaesng isn't affiliated with pyaes and shares no code with it.

The chart is from an Intel Core i7-7700. To draw it on your machine, run `python benchmarks/bench.py --chart`.

MIT license.
