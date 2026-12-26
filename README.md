<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/docs/assets/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/docs/assets/logo.svg" alt="pyaesng" width="400">
  </picture>
</p>

AES in pure Python. Like [pyaes](https://pypi.org/project/pyaes/), but modern and a lot faster.

![Columns that compare the speed of pyaes and pyaesng](https://raw.githubusercontent.com/Zikithezikit/pyaesng/main/benchmarks/speed.svg)

```bash
pip install pyaesng
```

It needs nothing but Python 3.8 or newer.

## Encrypt something

```python
import pyaesng

key = pyaesng.generate_key()
sealed = pyaesng.encrypt(b"attack at dawn", key)
message = pyaesng.decrypt(sealed, key)  # b"attack at dawn"
```

If the key is wrong or somebody changed the sealed message, `decrypt` raises an error.

And if you make a mistake, the error tells you how to fix it:

```text
pyaesng.encrypt("attack at dawn", key)
InvalidTypeError: data must be bytes, not str. Use text.encode()
```

## Coming from pyaes

Replace the word `pyaes` with `pyaesng` in your code. You'll get one warning, because the old names are deprecated.

## Read more

- [Examples](https://github.com/Zikithezikit/pyaesng/tree/main/examples): lock a file with a password, make a login token, and old pyaes code next to the new way
- [Guide](https://github.com/Zikithezikit/pyaesng/wiki/Guide): all the errors, CBC and the other modes, big files
- [Moving from pyaes](https://github.com/Zikithezikit/pyaesng/wiki/Migration): the new name for every old one
- [How it works](https://github.com/Zikithezikit/pyaesng/wiki/How-it-works): AES, [the bytes](https://github.com/Zikithezikit/pyaesng/wiki/Inside-the-bytes) and [the code](https://github.com/Zikithezikit/pyaesng/wiki/Inside-the-code) in drawings

pyaesng isn't affiliated with pyaes and shares no code with it. MIT license.
