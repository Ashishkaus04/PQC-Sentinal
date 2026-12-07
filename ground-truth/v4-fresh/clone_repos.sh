#!/usr/bin/env bash
# Clone the v4 fresh repos at the labeled commits. Usage: ./clone_repos.sh <target-dir>
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
python-nostr https://github.com/jeffthibault/python-nostr 37cb66ba2d3968b2d75cc8ad71c3550415ca47fe
pywebpush https://github.com/web-push-libs/pywebpush c682edce07187698b88d909eb40f5bb31736368b
python-keycloak https://github.com/marcospereirampj/python-keycloak c5848e806d8539e5e80d01d265e230ac870572f7
signxml https://github.com/XML-Security/signxml 2786396420fc8fb01d50d3796ae12b5f7afe508b
LIST
