import base64
import getpass
import os
import re
import runpy
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Dict

import pyaes
import pytest

import cryptojs_text
import encrypted_settings
import login_token
import openssl_file
import password_file
import pyaesng
import smart_plug
import telegram
import text_message
import video_segment
from support import run_python, seeded_bytes

EXAMPLES = Path(__file__).parent.parent / "examples"
SCRIPTS = sorted(path.relative_to(EXAMPLES).as_posix() for path in EXAMPLES.rglob("*.py"))
# What each script prints when it runs without arguments. The others need some.
OUTPUT = {
    "cryptojs_text.py": "b'attack at dawn'",
    "errors.py": "InvalidTag: wrong key, or the data was changed",
    "login_token.py": "logged in: dana",
    "openssl_file.py": "b'attack at dawn'\nwrong password: ",
    "from_pyaes/smart_plug.py": "on: True",
    "from_pyaes/telegram.py": "same result: True",
    "from_pyaes/text_message.py": "same result: True\nattack at dawn",
    "from_pyaes/video_segment.py": "b'a few frames'\nb'a few frames'",
}

KEY = seeded_bytes(1, 32)
KEY_128 = seeded_bytes(2, 16)
OTHER_KEY = seeded_bytes(3, 32)
IV = seeded_bytes(4, 16)
MESSAGE = b"attack at dawn"
PASSWORD = "correct horse"  # noqa: S105
# openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -pass pass:"correct horse" | base64
FROM_OPENSSL = base64.b64decode("U2FsdGVkX1/g6B7K4l4uQAuP6IS0hQNLiOTMRxTaaN0=")
# The same without -pbkdf2 and -iter, but with -md. CryptoJS does what openssl does with MD5.
FROM_OLD_OPENSSL = {
    "md5": base64.b64decode("U2FsdGVkX1+vpafeVp39wb/zrSQbfQ4Ja5Ohx183nTQ="),
    "sha256": base64.b64decode("U2FsdGVkX1/9UoLcrVTcXI4FyIWwxe2c6WKXzz6tjkc="),
}
SIZES = (0, 1, 15, 16, 17, 100)


@pytest.mark.parametrize("script", OUTPUT)
def test_the_examples_run_as_scripts(script: str) -> None:
    result = run_python(str(EXAMPLES / script))
    assert result.returncode == 0, result.stderr
    assert OUTPUT[script] in result.stdout


def test_the_index_has_every_example() -> None:
    links = re.findall(r"\]\((.+?\.py)\)", (EXAMPLES / "README.md").read_text())
    assert sorted(links) == SCRIPTS


def test_every_mistake_is_an_error_of_the_new_api() -> None:
    mistakes = runpy.run_path(str(EXAMPLES / "errors.py"))["MISTAKES"]
    for make_it in mistakes.values():
        with pytest.raises(pyaesng.AESError):
            make_it()


def test_a_file_can_be_locked_and_unlocked(tmp_path: Path) -> None:
    path = tmp_path / "diary.txt"
    path.write_bytes(MESSAGE)
    locked = password_file.lock(path, PASSWORD)
    assert MESSAGE not in locked.read_bytes()
    with pytest.raises(FileExistsError):
        password_file.unlock(locked, PASSWORD)
    path.unlink()
    assert password_file.unlock(locked, PASSWORD) == path
    assert path.read_bytes() == MESSAGE


def test_the_command_for_files_explains_what_went_wrong(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "diary.txt"
    path.write_bytes(MESSAGE)
    locked = password_file.lock(path, PASSWORD)
    path.unlink()
    monkeypatch.setattr(getpass, "getpass", lambda _="": "battery staple")
    monkeypatch.setattr(sys, "argv", ["password_file.py", "unlock", str(locked)])
    with pytest.raises(SystemExit, match=r"^wrong password, or the file was changed$"):
        password_file.main()
    monkeypatch.setattr(sys, "argv", ["password_file.py", "lock", str(path)])
    with pytest.raises(SystemExit, match="No such file"):
        password_file.main()


def test_a_typo_in_the_password_locks_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "diary.txt"
    path.write_bytes(MESSAGE)
    typed = iter(["correct horse", "corect horse"])
    monkeypatch.setattr(getpass, "getpass", lambda _="": next(typed))
    monkeypatch.setattr(sys, "argv", ["password_file.py", "lock", str(path)])
    with pytest.raises(SystemExit, match=r"^the passwords are not the same$"):
        password_file.main()
    assert list(tmp_path.iterdir()) == [path]


def test_a_token_names_its_user_until_it_is_too_old(monkeypatch: pytest.MonkeyPatch) -> None:
    token = login_token.make_token("dana", KEY)
    assert login_token.read_token(token, KEY) == "dana"
    later = time.time() + login_token.LIFETIME_SECONDS + 1
    monkeypatch.setattr(time, "time", lambda: later)
    with pytest.raises(login_token.TokenError, match="too old"):
        login_token.read_token(token, KEY)


def test_other_tokens_let_nobody_in() -> None:
    token = login_token.make_token("dana", KEY)
    forged = login_token.make_token("admin", OTHER_KEY)
    for bad_token in ("", "hello", "caf\xe9", token[:-4], token[4:], forged):
        with pytest.raises(login_token.TokenError):
            login_token.read_token(bad_token, KEY)


def test_settings_survive_on_disk_and_start_with_defaults(tmp_path: Path) -> None:
    path = tmp_path / "settings.locked"
    assert encrypted_settings.load(path, KEY) == encrypted_settings.Settings()
    settings = encrypted_settings.Settings(server="example.com", api_token="t0ken")  # noqa: S106
    encrypted_settings.save(settings, path, KEY)
    assert encrypted_settings.load(path, KEY) == settings
    assert b"t0ken" not in path.read_bytes()


@pytest.mark.parametrize(
    ("environment", "message"),
    [
        ({}, "please set SETTINGS_KEY"),
        ({"SETTINGS_KEY": "hunter2"}, "SETTINGS_KEY: non-hexadecimal number"),
        ({"SETTINGS_KEY": "abcd"}, "SETTINGS_KEY: key must be 16, 24 or 32 bytes, not 2"),
    ],
)
def test_the_settings_explain_what_is_wrong_with_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, environment: Dict[str, str], message: str
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(os, "environ", environment)
    with pytest.raises(SystemExit, match=f"^{re.escape(message)}"):
        encrypted_settings.main()


def test_settings_of_another_key_are_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(os, "environ", {"SETTINGS_KEY": KEY.hex()})
    encrypted_settings.main()
    path = Path("settings.locked")
    written = path.read_bytes()
    monkeypatch.setattr(os, "environ", {"SETTINGS_KEY": OTHER_KEY.hex()})
    with pytest.raises(SystemExit, match=r"^settings\.locked was written with another key"):
        encrypted_settings.main()
    assert path.read_bytes() == written


def test_openssl_files_can_be_read_and_written() -> None:
    assert openssl_file.decrypt(FROM_OPENSSL, PASSWORD) == MESSAGE
    assert openssl_file.decrypt(openssl_file.encrypt(MESSAGE, PASSWORD), PASSWORD) == MESSAGE
    with pytest.raises(pyaesng.InvalidPaddingError):
        openssl_file.decrypt(FROM_OPENSSL, "battery staple")
    with pytest.raises(ValueError, match="not from openssl"):
        openssl_file.decrypt(MESSAGE, PASSWORD)


@pytest.mark.parametrize("digest", FROM_OLD_OPENSSL)
def test_texts_of_cryptojs_and_older_openssl_files_can_be_read(digest: str) -> None:
    secret = FROM_OLD_OPENSSL[digest]
    assert cryptojs_text.decrypt(secret, PASSWORD, digest) == MESSAGE
    with pytest.raises(pyaesng.InvalidPaddingError):
        cryptojs_text.decrypt(secret, "battery staple", digest)
    with pytest.raises(ValueError, match="not from CryptoJS"):
        cryptojs_text.decrypt(MESSAGE, PASSWORD, digest)


# With pyaes in its place, the old code shows that it really was written for pyaes.
both_libraries = pytest.mark.parametrize("library", [pyaesng, pyaes], ids=["pyaesng", "pyaes"])


@both_libraries
@pytest.mark.parametrize("text", ["", "attack at dawn", "caf\xe9 at 3\xb0C", "x" * 100])
def test_texts_are_the_same_in_the_old_and_the_new_way(
    monkeypatch: pytest.MonkeyPatch, library: ModuleType, text: str
) -> None:
    ciphertext = text_message.encrypt_text(text, KEY, IV)
    assert pyaesng.decrypt_ctr(ciphertext, KEY, IV).decode("latin-1") == text
    monkeypatch.setattr(text_message, "pyaesng", library)
    assert text_message.encrypt_text_old(text, KEY, IV) == ciphertext


@both_libraries
@pytest.mark.parametrize("size", SIZES)
def test_video_segments_are_the_same_in_the_old_and_the_new_way(
    monkeypatch: pytest.MonkeyPatch, library: ModuleType, size: int
) -> None:
    video = seeded_bytes(size, size)
    segment = pyaesng.encrypt_cbc(video, KEY_128, iv=size.to_bytes(16, "big"))
    assert video_segment.decrypt_segment(segment, KEY_128, number=size) == video
    monkeypatch.setattr(video_segment, "pyaesng", library)
    assert video_segment.decrypt_segment_old(segment, KEY_128, number=size) == video


@both_libraries
@pytest.mark.parametrize("on", [True, False])
def test_plug_commands_are_the_same_in_the_old_and_the_new_way(
    monkeypatch: pytest.MonkeyPatch, library: ModuleType, *, on: bool
) -> None:
    command = smart_plug.switch(KEY_128, on=on)
    assert smart_plug.is_on(command, KEY_128) is on
    monkeypatch.setattr(smart_plug, "pyaesng", library)
    assert smart_plug.switch_old(KEY_128, on=on) == command


@both_libraries
@pytest.mark.parametrize("blocks", [0, 1, 2, 10])
def test_telegram_messages_are_the_same_in_the_old_and_the_new_way(
    monkeypatch: pytest.MonkeyPatch, library: ModuleType, blocks: int
) -> None:
    message, iv = seeded_bytes(blocks, 16 * blocks), seeded_bytes(5, 32)
    ciphertext = telegram.encrypt_ige(message, KEY, iv)
    monkeypatch.setattr(telegram, "pyaesng", library)
    assert telegram.encrypt_ige_old(message, KEY, iv) == ciphertext


def test_every_wrong_answer_of_a_plug_is_a_connection_error() -> None:
    answer = smart_plug.switch(KEY_128, on=True)
    broken_json = pyaesng.ECB(KEY_128).encrypt(pyaesng.pad(b"\xff not JSON"))
    # Among this many wrong keys, some give a valid padding by chance.
    for seed in range(100, 1100):
        with pytest.raises(ConnectionError):
            smart_plug.is_on(answer, seeded_bytes(seed, 16))
    for bad_answer in (b"", answer[:-1], broken_json):
        with pytest.raises(ConnectionError):
            smart_plug.is_on(bad_answer, KEY_128)
