Test vectors from published sources. Don't edit these files.

sp800_38a.json holds the encryption examples of NIST SP 800-38A, appendix F:
ECB (F.1), CBC (F.2), CFB8 and CFB128 (F.3), OFB (F.4) and CTR (F.5), each
with a 128, 192 and 256-bit key. The values were extracted from the text of the
standard by a script and the plaintexts and ciphertexts of each example joined
in block order. For CTR, "iv" is the initial counter block. NIST publications
are not subject to copyright in the United States.

aes_cbc_pkcs5_test.json is a byte-for-byte copy of src/data/aes_cbc_pkcs5_test.json
from the wycheproof crate 0.7.0 on crates.io, which packages the test vectors of
Project Wycheproof (https://github.com/C2SP/wycheproof). SHA-256:
e45234427e10cf91f27324e52afe8c00906f294dbae061535e2ae13dd300a46a.
It is licensed under the Apache License 2.0, in LICENSE-wycheproof.

aes_gcm_test.json is a byte-for-byte copy of src/data/aes_gcm_test.json from the
same crate, with the same license. SHA-256:
985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7.
