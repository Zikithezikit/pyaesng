#!/usr/bin/env bash
# The gate every commit must pass. Run it from the repository root, inside a
# virtual environment with requirements-dev.txt and `pip install -e .`.
# `git rebase --exec scripts/check.sh dev` checks each commit of a branch.
set -euo pipefail

ruff check .
ruff format --check .
mypy
python -m pytest
