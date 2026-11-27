#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

# Wrapper: roda triage.sh com defaults mais seguros para containers
# Uso: ./triage-fast.sh --all
#      ./triage-fast.sh --module 02
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
export MODULE_TIMEOUT="${MODULE_TIMEOUT:-45}"
export SEARCH_DEPTH="${SEARCH_DEPTH:-3}"
export MAX_RESULTS="${MAX_RESULTS:-40}"
export TRIAGE_EXTRA_EXCLUDES="${TRIAGE_EXTRA_EXCLUDES:-/home/kasm-user/.local,/home/kasm-user/go,/home/kasm-user/.npm,/home/kasm-user/.cache}"
exec ./triage.sh "$@"
