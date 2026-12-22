import os
import subprocess
import sys
from pathlib import Path
from typing import List

import pyaesng
from support import MODE_NAMES

UPSTREAM = Path(__file__).parent / "upstream"
MODE_COUNT = len(MODE_NAMES)
# Every mode padded, ECB and CBC unpadded, every mode as a stream, and the case of pyaes issue 15.
BLOCKFEEDER_CHECKS = MODE_COUNT + 2 + MODE_COUNT + 1


def run_script(name: str) -> List[str]:
    environment = dict(os.environ, PYTHONPATH=str(Path(pyaesng.__file__).parent.parent))
    finished = subprocess.run(  # noqa: S603 -- runs a file of this repository with this Python
        [sys.executable, str(UPSTREAM / name)],
        capture_output=True,
        check=False,
        env=environment,
        text=True,
    )
    assert finished.returncode == 0, finished.stdout + finished.stderr
    return finished.stdout.splitlines()


def test_the_pyaes_cipher_script_agrees_with_pycryptodome() -> None:
    lines = run_script("test-aes.py")
    assert sum(line.startswith("Mode: ") for line in lines) == MODE_COUNT
    assert lines[-1] == "All test cases passes!"


def test_the_pyaes_blockfeeder_script_passes_every_check() -> None:
    lines = run_script("test-blockfeeder.py")
    results = [line.rsplit("passed=", 1)[1] for line in lines if "passed=" in line]
    assert results == ["True"] * BLOCKFEEDER_CHECKS
