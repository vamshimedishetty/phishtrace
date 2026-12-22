#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
if [ -x "./venv/bin/python3" ]; then
    exec ./venv/bin/python3 -B webapp.py --open "$@"
fi
export PYTHONDONTWRITEBYTECODE=1
exec python3 webapp.py --open "$@"
