#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required. Install Python 3 and rerun ./run.sh" >&2
  exit 1
fi

python3 -m unittest discover -s tests
python3 server.py
