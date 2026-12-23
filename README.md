<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/docs/assets/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/docs/assets/logo.svg" alt="pyaesng" width="400">
  </picture>
</p>

AES in pure Python. Same names and same output as [pyaes](https://pypi.org/project/pyaes/), just a lot faster.

![Columns that compare the speed of pyaes and pyaesng](https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/benchmarks/speed.svg)

```bash
pip install pyaesng
```

Python 3.8 and newer, PyPy too. No dependencies.

## Switch from pyaes

Replace `pyaes` with `pyaesng` in your code. That's it.

```python
import os

import pyaesng

key = os.urandom(32)
iv = os.urandom(16)
message = b"a message of any length"

encrypter = pyaesng.Encrypter(pyaesng.AESModeOfOperationCBC(key, iv))
ciphertext = encrypter.feed(message) + encrypter.feed()

# Decrypting needs a new mode object.
decrypter = pyaesng.Decrypter(pyaesng.AESModeOfOperationCBC(key, iv))
assert decrypter.feed(ciphertext) + decrypter.feed() == message
```

## What's different

pyaes loses data in some cases and says nothing. pyaesng raises a `ValueError`:

- the last byte of the padding is 0
- CFB segments above 16 bytes

CTR without a counter and CBC or OFB without an IV work as in pyaes, with a `RuntimeWarning`, because that is only safe for one message per key. The [changelog](https://github.com/Zikithezikit/pyaesng/blob/main/CHANGELOG.md) has the full list.

## Good to know

- Can you install [cryptography](https://pypi.org/project/cryptography/)? Then use that. It's about 350 times faster than pyaesng.
- AES in pure Python isn't constant time. Another program on the same machine may be able to work out the key.
- pyaesng isn't affiliated with pyaes and shares no code with it.

The chart is from an Intel Core i7-7700. To draw it on your machine, run `python benchmarks/bench.py --chart`.

MIT license.
