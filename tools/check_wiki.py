"""Check the pages of the wiki: samples, errors and links.

    git clone https://github.com/Zikithezikit/pyaesng.wiki.git
    python tools/check_wiki.py pyaesng.wiki

This runs the code on the pages. Only people with write access to the repository can edit them.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterator, Set

import pyaesng
from pyaesng._warn import _MESSAGE

ROOT = Path(__file__).resolve().parent.parent
WIKI = "https://github.com/Zikithezikit/pyaesng/wiki/"
WIKI_FILES = "https://raw.githubusercontent.com/wiki/Zikithezikit/pyaesng/"
REPOSITORY_FILES = r"https://github\.com/Zikithezikit/pyaesng/(?:blob|tree)/main/"

# Goes on after the recipe for CBC files. A socket gives fewer bytes than asked for.
SHORT_READS = """
class Socket(io.BytesIO):
    def read(self, size):
        return super().read(7)


for size in (0, 1, 15, 16, 17, 1000):
    data = os.urandom(size)
    encrypted, decrypted = io.BytesIO(), io.BytesIO()
    encrypt_file(Socket(data), encrypted, key, iv)
    assert encrypted.getvalue() == pyaesng.encrypt_cbc(data, key, iv)
    decrypt_file(Socket(encrypted.getvalue()), decrypted, key, iv)
    assert decrypted.getvalue() == data
"""


def broken_samples(text: str) -> Iterator[str]:
    for sample in re.findall(r"```python\n(.*?)```", text, re.DOTALL):
        code = sample + SHORT_READS if "def encrypt_file" in sample else sample
        result = subprocess.run(  # noqa: S603 -- the code on our own pages
            [sys.executable, "-c", code], capture_output=True, check=False, text=True
        )
        if result.returncode:
            yield f"{result.stderr.splitlines()[-1]} in\n{sample}"


def wrong_errors(text: str) -> Iterator[str]:
    names = {"pyaesng": pyaesng, "key": pyaesng.generate_key(), "iv": bytes(16)}
    for call, shown in re.findall(r"^(pyaesng\..*)\n(\w+: .*)$", text, re.MULTILINE):
        try:
            eval(call, names)  # noqa: S307 -- our own pages
        except pyaesng.AESError as error:
            real = f"{type(error).__name__}: {error}"
        else:
            real = "no error"
        if real != shown:
            yield f"{call} gives {real}"


def anchors(page: Path) -> Set[str]:
    """The names GitHub gives the headings of a page."""
    text = re.sub(r"```.*?```", "", page.read_text(), flags=re.DOTALL)
    headings = re.findall(r"^#+ (.*)$", text, re.MULTILINE)
    return {re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-") for heading in headings}


def broken_links(page: Path) -> Iterator[str]:
    for link in re.findall(r"\]\(([^)\s]+)\)", page.read_text()):
        name, _, anchor = link.partition("#")
        if re.match(REPOSITORY_FILES, name):
            found = (ROOT / re.sub(REPOSITORY_FILES, "", name)).exists()
        elif name.startswith(WIKI_FILES):
            found = (page.parent / name[len(WIKI_FILES) :]).is_file()
        elif "://" in name:
            continue
        else:
            target = page.with_name(f"{name}.md") if name else page
            found = target.is_file() and (not anchor or anchor in anchors(target))
        if not found:
            yield f"{link} leads nowhere"


def problems(wiki: Path) -> Iterator[str]:
    for page in sorted(wiki.glob("*.md")):
        text = page.read_text()
        for problem in (*broken_samples(text), *wrong_errors(text), *broken_links(page)):
            yield f"{page.name}: {problem}"
    advice, _, name = _MESSAGE.partition(WIKI)
    page = wiki / f"{name}.md"
    if not page.is_file() or advice not in page.read_text():
        yield f"the warning about the pyaes names isn't on the page it links to, {page.name}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Check the pages of the wiki.")
    parser.add_argument("wiki", type=Path, help="a clone of the wiki")
    found = list(problems(parser.parse_args().wiki))
    if found:
        sys.exit("\n".join(found))


if __name__ == "__main__":
    main()
