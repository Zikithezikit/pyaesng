#!/usr/bin/env bash
# Check the wheel and the sdist before they are published: what is in them, and
# that each passes the tests when it is installed in an empty environment.
#
#     scripts/check_dists.sh [directory]
#
# The directory holds the two files. Without it they are built first, which
# needs requirements-build.txt.
set -euo pipefail
export LC_ALL=C
unset PYTHONPATH

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ $# -gt 0 ]; then
    dist=$(cd "$1" && pwd)
else
    dist=$work/dist
    python -m build --no-isolation --outdir "$dist" "$root"
fi

shopt -s nullglob
wheels=("$dist"/*.whl)
sdists=("$dist"/*.tar.gz)
if [ "${#wheels[@]}" -ne 1 ] || [ "${#sdists[@]}" -ne 1 ]; then
    echo "expected one wheel and one sdist in $dist" >&2
    exit 1
fi
wheel=${wheels[0]}
sdist=${sdists[0]}

# hatchling takes untracked files too, so compare with what git has.
git -C "$root" ls-files | sort > "$work/tracked"
unzip -Z1 "$wheel" | grep -v '\.dist-info/' | sed 's|^|src/|' | sort > "$work/wheel"
tar -tzf "$sdist" | cut -d/ -f2- | grep -vx 'PKG-INFO' | sort > "$work/sdist"
if comm -23 "$work/wheel" "$work/tracked" | grep .; then
    echo "the wheel has files that are not in git under src/" >&2
    exit 1
fi
if comm -23 "$work/sdist" "$work/tracked" | grep .; then
    echo "the sdist has files that are not in git" >&2
    exit 1
fi
if ! grep -qx 'src/pyaesng/py.typed' "$work/wheel"; then
    echo "the wheel has no pyaesng/py.typed" >&2
    exit 1
fi

tar -xzf "$sdist" -C "$work"
tests=$work/$(basename "$sdist" .tar.gz)
# Without the sources the tests can only import the installed package.
rm -r "$tests/src"

for package in "$wheel" "$sdist"; do
    venv=$work/venv-$(basename "$package")
    python -m venv "$venv"
    "$venv/bin/python" -m pip install --quiet -r "$tests/requirements-test.txt" "$package"
    (cd "$tests" && "$venv/bin/python" -m pytest -p no:cacheprovider -q)
done
