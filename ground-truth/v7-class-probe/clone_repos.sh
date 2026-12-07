#!/usr/bin/env bash
# Clone the v7 probe repos at the frozen commits: bash clone_repos.sh ~/gt/v7
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
pyhpke https://github.com/dajiaji/pyhpke 51a656405f2db113d19621990a7f9169352672da
py-libp2p https://github.com/libp2p/py-libp2p 15982b2407ea1a9fd9394f557e4f67f9ea81e8f6
endesive https://github.com/m32/endesive 77b38207729b741c926048ea32ef836386a1c267
pycose https://github.com/TimothyClaeys/pycose 1458ddf14efffbd00bc4052d9026b63da725098e
LIST
