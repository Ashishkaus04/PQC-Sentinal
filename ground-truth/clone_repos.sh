#!/usr/bin/env bash
# Clone the 8 ground-truth repos at the exact labeled commits.
# Usage: ./clone_repos.sh <target-dir>
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
pyjwt https://github.com/jpadilla/pyjwt 0d231bfe088fc9af9a102ad04533daa50cbb2ac5
paramiko https://github.com/paramiko/paramiko e93073265bd7d3347ccf9f04fc1d37708edf5ea2
google-auth-library-python https://github.com/googleapis/google-auth-library-python 2ea24b03436765fa3cf279ce148482ff6332136b
py_webauthn https://github.com/duo-labs/py_webauthn c9ba2b7dad6b76bec89e44c76c8ed81fc43287bb
httpsig https://github.com/ahknight/httpsig 8712e9b026eb6053d42bc52612a3cc42380829df
certbot https://github.com/certbot/certbot 20544631bbcb6c1b76fc2673877a5bc3efa11809
magic-wormhole https://github.com/magic-wormhole/magic-wormhole 9998f5ff637b30088d24a10051e8209cb53ae455
fabric https://github.com/fabric/fabric ded51893f02c33d2bc7c157624c44a039a952037
LIST
