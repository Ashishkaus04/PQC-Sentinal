#!/usr/bin/env bash
# Clone the v3 fresh repos at the labeled commits. Usage: ./clone_repos.sh <target-dir>
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
trustme https://github.com/python-trio/trustme 3316e32594ea4a525be7d4ccc74c1e999726fd34
josepy https://github.com/certbot/josepy 9a323ec538577805a2909ddf4f28753fbab2fa0a
microsoft-authentication-library-for-python https://github.com/AzureAD/microsoft-authentication-library-for-python efe27a1d160cd9acf15daa3d86dd588a873b0eb6
eth-account https://github.com/ethereum/eth-account 68d478cecfe8f2afe97ae477a94de53474a2889a
LIST
