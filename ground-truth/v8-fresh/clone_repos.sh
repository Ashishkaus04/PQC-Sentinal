#!/usr/bin/env bash
# Clone the v8 probe repos at the fixed commits: bash clone_repos.sh ~/gt/v8
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  [ -d "$dir" ] || git clone -q "$url" "$dir"
  git -C "$dir" checkout -q "$commit"
  echo "$dir @ $(git -C "$dir" rev-parse --short HEAD)"
done <<'LIST'
aioquic https://github.com/aiortc/aioquic 41bffc579169f40d1a722eb837d17e508aaea8c2
HAP-python https://github.com/ikalchev/HAP-python 9bc4a6da966babb497adfd0de2d5a0d9dd0b3217
aws-encryption-sdk-python https://github.com/aws/aws-encryption-sdk-python ba0e2352949c3dd4b72c3fe977f148d859d1c2f3
secretstorage https://github.com/mitya57/secretstorage ae65d9ed5e009808fe1788001f7704922edf80ec
pysaml2 https://github.com/IdentityPython/pysaml2 2fb5b50ad348e31f4847252c80261b89ccd9f053
nkeys.py https://github.com/nats-io/nkeys.py d066bb4a90d91b73bcad0cb455aa932f8e26f7e9
LIST
