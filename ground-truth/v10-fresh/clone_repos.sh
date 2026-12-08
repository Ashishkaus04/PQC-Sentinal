#!/usr/bin/env bash
# Clone the v10-fresh repos at the labeled commits into ${1:-~/gt-v10}
set -euo pipefail
D="${1:-$HOME/gt-v10}"; mkdir -p "$D"; cd "$D"
[ -d in-toto ] || { git init -q in-toto && git -C in-toto remote add origin https://github.com/in-toto/in-toto; }
git -C in-toto fetch -q --depth 1 origin e352b43ad7cb8915d84c36d791aa61346152a0a3 && git -C in-toto checkout -q FETCH_HEAD
[ -d cloud-init ] || { git init -q cloud-init && git -C cloud-init remote add origin https://github.com/canonical/cloud-init; }
git -C cloud-init fetch -q --depth 1 origin faa0d79a5e32f854bac56a2a2531f9fceee1859e && git -C cloud-init checkout -q FETCH_HEAD
[ -d ape ] || { git init -q ape && git -C ape remote add origin https://github.com/ApeWorX/ape; }
git -C ape fetch -q --depth 1 origin bd4550f52734f33acabbcae71dfcc3727583fd61 && git -C ape checkout -q FETCH_HEAD
[ -d oscrypto ] || { git init -q oscrypto && git -C oscrypto remote add origin https://github.com/wbond/oscrypto; }
git -C oscrypto fetch -q --depth 1 origin 76bfdcb7285d856c44f8d0fbafe0ecca1c6d2f8b && git -C oscrypto checkout -q FETCH_HEAD
[ -d mkosi ] || { git init -q mkosi && git -C mkosi remote add origin https://github.com/systemd/mkosi; }
git -C mkosi fetch -q --depth 1 origin 64ec65d461a2aad8b6d4039094fc5f092f7b7119 && git -C mkosi checkout -q FETCH_HEAD
