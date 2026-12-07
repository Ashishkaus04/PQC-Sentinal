#!/usr/bin/env bash
# Clone the v6 probe repos at the frozen commits: bash clone_repos.sh ~/gt/v6
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
eciespy https://github.com/ecies/py 93f1cf3
aiortc https://github.com/aiortc/aiortc ae0d8b0
python-x3dh https://github.com/Syndace/python-x3dh 237e61f
pyHanko https://github.com/MatthiasValvekens/pyHanko 5140382
LIST
