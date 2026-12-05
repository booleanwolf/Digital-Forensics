#!/usr/bin/env bash
# Push to GitHub using the token in .env.local (gitignored, never committed).
#   usage: ./scripts/git-push.sh [<git push args...>]
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f .env.local ] || { echo "missing .env.local (copy .env.example and fill it in)" >&2; exit 1; }
TOK="$(sed -n 's/^GITHUB_TOKEN=//p' .env.local)"
[ -n "$TOK" ] || { echo "GITHUB_TOKEN not set in .env.local" >&2; exit 1; }

AUTH="Authorization: Basic $(printf 'x-access-token:%s' "$TOK" | base64 -w0)"
if [ "$#" -eq 0 ]; then set -- origin main; fi
git -c credential.helper= -c "http.https://github.com/.extraheader=$AUTH" \
    push "$@" 2>&1 | sed "s/$TOK/***/g"
