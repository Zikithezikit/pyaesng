# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.2.3 - 2026-12-27

### Added

- `examples/cryptojs_text.py`, which reads what CryptoJS and `openssl enc`
  without `-pbkdf2` wrote.
- The pages of the wiki are also a
  [website](https://zikithezikit.github.io/pyaesng/), where search engines find
  them.

### Changed

- Short messages are faster. On Python 3.13 `encrypt` takes 0.08 ms for
  16 bytes and 0.13 ms for 100, with 0.2.2 it was 0.30 and 0.38. CTR, ECB and
  the decryption of CBC and CFB get fast from 4 blocks on and not from 28. With
  440 bytes `encrypt_ctr` and `decrypt_cbc` take a third of the time. On PyPy
  only AES-GCM is faster.
- Long messages are 1.1 to 1.5 times as fast in the same modes, except on
  Python 3.13, where they take as long as before.
- Big messages take less memory. `encrypt`, `decrypt` and `encrypt_cbc` need
  about twice the size of the message. Before it was 4, 6 and 10 times.
- The guide and the page about moving from pyaes are in the
  [wiki](https://github.com/Zikithezikit/pyaesng/wiki), next to new pages about
  how AES and the code work. The deprecation warning links there.

### Fixed

- The error for data that isn't whole blocks no longer says to pad it when you
  decrypt. It says that the data was cut off or is still Base64, in
  `decrypt_cbc` too.
- The error for a key of the wrong size links to the lines that make a key from
  a password. `hashlib.scrypt(..., dklen=32)`, as it said before, doesn't run.
- mypy and pyright accept `mmap`, `array` and every other buffer in the new API.
  At run time they always worked.
- A `CFB` call that was interrupted, for example by Ctrl-C, can be repeated.
  Before, the next call could start with a few bytes of the interrupted one.
- A pickled mode of the old names takes about 500 bytes and no longer has the
  prepared round keys in it, up to 250 KB that only the same version can load.
  A pickle from 0.2.2 loads here unless the mode got 28 blocks or more in one
  call, or 28 segments to decrypt with CFB.

## 0.2.2 - 2026-12-23

### Fixed

- A CTR or OFB call that is interrupted, for example by Ctrl-C, can't make the
  next call on the same object use keystream twice any more.
- CFB encryption with segments of one byte, the default in pyaes, takes 2 bytes
  of memory for every byte of data and not over 100.
- Decrypted data with a wrong padding no longer shows up in the traceback of
  `strip_PKCS7_padding` and the feeders, for tools that log local variables.

## 0.2.1 - 2026-12-23

The code is that of 0.2.0.

### Added

- `docs/guide.md`, with everything that is too deep for the README.
- `examples`, nine scripts to run and copy from.

## 0.2.0 - 2026-12-23

An API of its own, next to the names of pyaes. `docs/migration.md` shows how to
write each pyaes call with it.

### Added

- `encrypt(data, key)` and `decrypt(sealed, key)`: AES-GCM with a random
  12-byte nonce, written as the nonce, the ciphertext and a 16-byte tag.
  `decrypt` raises `InvalidTag` for a wrong key and for changed or cut data.
  Both refuse a 32-byte key of hex digits, which somebody forgot to decode.
  `generate_key()` returns 32 random bytes.
- `AESGCM`, with the `encrypt`, `decrypt` and `generate_key` of the class of
  that name in cryptography: the same results, nonces of 8 to 128 bytes and
  associated data.
- `encrypt_cbc` and `decrypt_cbc` for a whole message with PKCS#7 padding,
  `encrypt_ctr` and `decrypt_ctr`, and `encrypt_ige` and `decrypt_ige` for the
  IGE mode of Telegram, with a 32-byte iv and the argument order of cryptg.
- `ECB`, `CBC`, `CTR`, `OFB` and `CFB` for data in pieces. A `CBC`, `CTR`,
  `OFB` or `CFB` object either encrypts or decrypts. `CFB` takes data of any
  length and needs `segment_bytes`. Objects that hold a key cannot be copied or
  pickled.
- `pad` and `unpad`, PKCS#7 for 16-byte blocks.
- The errors `AESError`, `InvalidTypeError`, `InvalidInputError`,
  `InvalidKeyError`, `InvalidPaddingError` and `InvalidTag`. The messages say
  what to do, for example `data must be bytes, not str. Use text.encode()`.
  They hold sizes and type names, never key bytes or data.
- The new names take `bytes`, `bytearray` or `memoryview`, never `str`, and
  return `bytes`.

### Changed

- The names of pyaes do what pyaes does where 0.1.0 raised an error. CTR
  without a counter starts at 1, and CBC and OFB without an IV start from
  zeros, each with a `RuntimeWarning`. `strip_PKCS7_padding` and the feeders
  look at the last byte of the padding only. `append_PKCS7_padding` returns a
  `bytearray` for a `bytearray`. Every `copy.copy` of a CTR mode starts where
  the original was, not only the first one. Errors are left only where pyaes
  would lose or change data.

### Deprecated

- The names of pyaes, such as `AES`, `AESModeOfOperationCBC`, `Counter` and
  `Encrypter`. They keep working. The first `AES` object of a process, which
  every mode object makes, gives a `PyaesDeprecationWarning`. Code that turns
  warnings into errors, as `pytest -W error` does, fails there.
  `docs/migration.md` shows how to silence it.

### Removed

- `install_as_pyaes()`. Replace `pyaes` by `pyaesng` in the code instead.

## 0.1.0 - 2026-12-22

The first release. It covers the whole API of pyaes 1.6.1 under the same names,
and every valid pyaes call returns the same bytes, apart from the changes below.

### Added

- `pyaesng.aes`, `pyaesng.blockfeeder` and `pyaesng.util` with the classes,
  functions and constants of pyaes: `AES`, `Counter`, the ECB, CBC, CFB, OFB
  and CTR modes, `AESModesOfOperation`, `Encrypter`, `Decrypter`,
  `encrypt_stream`, `decrypt_stream` and the PKCS#7 padding helpers.
- `install_as_pyaes()` makes `import pyaes` and its submodules return
  pyaesng, for libraries that import pyaes themselves. It raises
  `RuntimeError` if the real pyaes is already imported.
- ECB and CBC take any positive multiple of 16 bytes per call.
- Data and IVs can be `bytearray` or `memoryview`.
- `AESModeOfOperationCTR(key, iv=iv)` takes the first counter block as 16
  bytes.
- Type hints, with a `py.typed` marker.

### Changed

- CTR without a counter raises `ValueError` at the first `encrypt` or
  `decrypt`. pyaes used `Counter(1)`; pass `counter=Counter(1)` to read data
  encrypted that way.
- CBC and OFB without an IV raise `ValueError` in the constructor. pyaes used
  16 zero bytes; pass `iv=bytes(16)` to read data encrypted that way.
- `strip_PKCS7_padding` and the decrypting feeders raise
  `ValueError("invalid padding byte")` when the last byte is 0 or the padding
  bytes do not match. pyaes returned empty or cut data.
- A CFB `segment_size` above 16 or below 0 raises `ValueError` in the
  constructor. pyaes dropped data.
- A value that is not a byte raises `ValueError`: a character above 255 in a
  `str` for ECB or CBC or in an IV, or a value outside 0 to 255 in a block
  for `AES.encrypt`. pyaes encrypted something else.
- The errors pyaes raised as a bare `Exception` are `ValueError` with the same
  text.
- `append_PKCS7_padding` returns `bytes` for a `bytearray`.
- `blockfeeder.BLOCK_SIZE`, the chunk size of `encrypt_stream` and
  `decrypt_stream`, is 65536 instead of 8192. The output does not change.

### Removed

- The lookup tables on the `AES` class (`AES.S`, `AES.T1` and so on) and the
  private attributes, except `_aes` on the modes and `_counter` on CTR mode and
  `Counter`.
