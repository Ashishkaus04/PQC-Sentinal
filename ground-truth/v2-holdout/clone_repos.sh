#!/usr/bin/env bash
# Clone the v2 held-out repos at the exact labeled commits.
# Usage: ./clone_repos.sh <target-dir>
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
python-fido2 https://github.com/Yubico/python-fido2 9d5991d6785e20bd487c8b6c996df6ce2226642a
securesystemslib https://github.com/secure-systems-lab/securesystemslib e1a6ca563021f1f43d67eaabe4881f8d6dd18ee8
djangorestframework-simplejwt https://github.com/jazzband/djangorestframework-simplejwt 4949330fbe0ad380346e76fe5c60679412c41cdf
bit https://github.com/ofek/bit 45ce495338f86bac8ee85b88aaa75813cdd50808
ssh-audit https://github.com/jtesta/ssh-audit 92d5cd513e2e8cd199ed6c1f27f3446d9b31a5bc
acme-tiny https://github.com/diafygi/acme-tiny dc2c102314a56580facafce2249b292cebcfc42b
LIST
