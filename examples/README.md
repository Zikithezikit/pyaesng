# Examples

Small scripts to run, read and copy from. They need nothing but `pip install pyaesng`.

- [password_file.py](password_file.py): lock a file with a password
- [login_token.py](login_token.py): a login cookie that nobody can read or change
- [encrypted_settings.py](encrypted_settings.py): settings on disk, with the key in an environment variable
- [openssl_file.py](openssl_file.py): read and write the files of the `openssl` command
- [cryptojs_text.py](cryptojs_text.py): read what CryptoJS and older `openssl` commands wrote
- [errors.py](errors.py): the mistakes everybody makes once, and what pyaesng says to them

## Code that was written for pyaes

Each file has the old code, with only the word `pyaes` replaced, and next to it the new way.

- [text_message.py](from_pyaes/text_message.py): a text in CTR mode
- [video_segment.py](from_pyaes/video_segment.py): a piece of an HLS video, which is CBC
- [smart_plug.py](from_pyaes/smart_plug.py): a command for a smart plug, which is ECB
- [telegram.py](from_pyaes/telegram.py): a Telegram message, which is IGE
