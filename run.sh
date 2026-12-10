#!/usr/bin/env bash
# Start the UniFi Support File Analyzer and open it in the browser.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v bun >/dev/null 2>&1; then
  echo "This tool needs Bun (https://bun.com). Install it with:"
  echo "  curl -fsSL https://bun.com/install | bash"
  exit 1
fi

# node_modules existing is not the same as the install having finished: an
# interrupted first run leaves the directory behind part-filled. Ask bun,
# which checks the lockfile against what is actually installed.
bun install --frozen-lockfile >/dev/null 2>&1 || bun install

# Any .tgz sitting next to this script is imported on startup, so you can just
# drop a support file into the folder instead of uploading it through the UI.
exec bun run.ts "$@"
