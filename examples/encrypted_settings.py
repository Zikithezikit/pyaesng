"""Settings that are encrypted on disk. The key comes from an environment variable.

Make a key once and keep it somewhere safe:

python -c "import pyaesng; print(pyaesng.generate_key().hex())"
"""

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

import pyaesng


@dataclass
class Settings:
    server: str = "localhost"
    api_token: str = ""


def save(settings: Settings, path: Path, key: bytes) -> None:
    # The old file stays until the new one is complete.
    new_path = path.with_name(f"{path.name}.new")
    new_path.write_bytes(pyaesng.encrypt(json.dumps(asdict(settings)).encode(), key))
    new_path.replace(path)


def load(path: Path, key: bytes) -> Settings:
    try:
        return Settings(**json.loads(pyaesng.decrypt(path.read_bytes(), key)))
    except FileNotFoundError:
        return Settings()


def main() -> None:
    path = Path("settings.locked")
    try:
        key = bytes.fromhex(os.environ["SETTINGS_KEY"])
        settings = load(path, key)
        save(settings, path, key)
    except KeyError:
        raise SystemExit("please set SETTINGS_KEY") from None
    except pyaesng.InvalidTag:
        raise SystemExit(f"{path} was written with another key, or somebody changed it") from None
    except ValueError as error:
        # Not hex at all, or an InvalidKeyError. Both say what is wrong.
        raise SystemExit(f"SETTINGS_KEY: {error}") from None
    print("server:", settings.server)


if __name__ == "__main__":
    main()
