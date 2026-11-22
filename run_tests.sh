#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Spare Cycles Lab <sparecycleslab@gmail.com>
# Author: Spare Cycles Lab <sparecycleslab@gmail.com>
# Runs the offline X Unfollow test suite. Everything (temp files, bytecode) stays inside this folder.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .tmp
export TMPDIR="$PWD/.tmp" TEMP="$PWD/.tmp" TMP="$PWD/.tmp"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPYCACHEPREFIX="$PWD/.tmp/pycache"
status=0
"${PYTHON:-python3}" -B -m unittest discover -s tests -v "$@" || status=$?
rm -rf .tmp
exit $status
