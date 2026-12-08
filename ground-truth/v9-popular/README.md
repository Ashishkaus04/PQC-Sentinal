# Ground truth v9: the 29 popular projects from the 2026-12-08 scan

Labeled on 2026-12-08, before any scanner or classifier change made because of that scan.
Labels follow the same rules and schema as v1-v4 (`../README.md`), with three additions
written down in `labels.yaml` → `scope_rule`:

- CLI tools run as subprocesses (`xmlsec1`, `gpg`, `ssh-keygen`, `debsign`) are labeled as
  third-party high-level APIs when the repo does keygen/sign/verify/encrypt/decrypt through
  them. Importing keys into OS keyrings (`rpm --import`, `apt-key`) is not labeled.
- Native cffi/ctypes calls are labeled when the algorithm is in the function name
  (`RSA_generate_key_ex`, Salt's `RSA_private_encrypt`). That differs from v1's google-auth-045,
  where the native signer hides the algorithm.
- web3.py's `web3/_utils/module_testing/` is test code that `evaluate.py`'s test filter does not
  catch, so each file there has one whole-file ambiguous label.

## Who labeled it (read this first)

**Claude labeled it, not an outside person.** It was done in a separate thread from the one fixing
the scanner. That thread got no labels, and this one didn't read the scanner code or its changes.
Labels came from reading source only. The 0.1.0 findings for these repos
(`../../popular-scan-2026-12-08/findings/`) were not consulted. The scan's summary was not fully
blind, though: project notes and the request named four known detector misses (botocore SigV4a,
web3.py eth_account, python-tuf securesystemslib, Salt's ctypes rsax931). All four are labeled.
Treat that as a known bias toward finding them. The same model family also writes the scanner,
so shared blind spots are likely. An outside labeler is still the real fix.

## Tiers

- **unseen (15 repos, 229 core labels):** never labeled or tuned on before. This is the honest
  test number.
- **seen (9 repos, 200 core labels):** asyncssh, authlib, python-jose, oauthlib, dnspython,
  mitmproxy, certbot (acme + plugins), requests and httpx. They were used before for class
  probes (v5), fallback false-positive checks, or certbot in v1 at another commit and scope. They
  were never call-site labeled for detection, but report them separately.
- **excluded (5 repos):** pyjwt, paramiko, google-auth-library-python, py_webauthn and fabric.
  v1 already labels them **at the same commits**, and they are tuned-on. Use v1 for those.

Four unseen repos plus requests and httpx have **zero labels**. They test precision only, so any
finding there is a false positive. The same goes for dnspython's ML-DSA module and Twisted's
ML-KEM calls, which are deliberately unlabeled.

## Counts

474 labels: 429 core and 45 unscored.

| Repo | Tier | Commit | Core | Unscored | Core classes |
|---|---|---|---|---|---|
| [aiohttp](https://github.com/aio-libs/aiohttp) | unseen | `9129a46` | 0 | 0 |  |
| [ansible](https://github.com/ansible/ansible) | unseen | `439ded1` | 8 | 0 | change_code 7, blocked_protocol 1 |
| [botocore](https://github.com/boto/botocore) | unseen | `3f4323c` | 3 | 0 | blocked_protocol 3 |
| [django](https://github.com/django/django) | unseen | `88a5954` | 0 | 0 |  |
| [docker-py](https://github.com/docker/docker-py) | unseen | `5eb575b` | 1 | 1 | upgrade_library 1 |
| [pyopenssl](https://github.com/pyca/pyopenssl) | unseen | `edd41a0` | 14 | 5 | upgrade_library 8, change_code 6 |
| [pysaml2](https://github.com/IdentityPython/pysaml2) | unseen | `2fb5b50` | 19 | 0 | blocked_protocol 14, change_code 5 |
| [python-tuf](https://github.com/theupdateframework/python-tuf) | unseen | `e7cfe11` | 4 | 0 | upgrade_library 4 |
| [python3-saml](https://github.com/SAML-Toolkits/python3-saml) | unseen | `b1cdd1c` | 13 | 0 | blocked_protocol 13 |
| [salt](https://github.com/saltstack/salt) | unseen | `e1670d3` | 98 | 14 | change_code 70, upgrade_library 26, blocked_protocol 2 |
| [scrapy](https://github.com/scrapy/scrapy) | unseen | `d890731` | 0 | 0 |  |
| [sigstore-python](https://github.com/sigstore/sigstore-python) | unseen | `c98a5c4` | 18 | 3 | blocked_protocol 18 |
| [twisted](https://github.com/twisted/twisted) | unseen | `d0d9334` | 46 | 1 | change_code 31, blocked_protocol 10, already_hybrid 3, upgrade_library 2 |
| [urllib3](https://github.com/urllib3/urllib3) | unseen | `90afd7d` | 2 | 0 | blocked_protocol 2 |
| [web3.py](https://github.com/ethereum/web3.py) | unseen | `507d31e` | 3 | 10 | blocked_protocol 3 |
| [asyncssh](https://github.com/ronf/asyncssh) | seen | `6e7b7ef` | 43 | 3 | blocked_protocol 23, change_code 20 |
| [authlib](https://github.com/authlib/authlib) | seen | `463ff2b` | 76 | 1 | upgrade_library 43, change_code 25, blocked_protocol 8 |
| [python-jose](https://github.com/mpdavis/python-jose) | seen | `018b310` | 32 | 1 | change_code 28, blocked_protocol 4 |
| [oauthlib](https://github.com/oauthlib/oauthlib) | seen | `179287a` | 5 | 0 | blocked_protocol 3, upgrade_library 2 |
| [dnspython](https://github.com/rthalley/dnspython) | seen | `8b9dc46` | 22 | 0 | blocked_protocol 22 |
| [mitmproxy](https://github.com/mitmproxy/mitmproxy) | seen | `ea51194` | 15 | 5 | blocked_protocol 12, upgrade_library 2, change_code 1 |
| [certbot](https://github.com/certbot/certbot) | seen | `e615fe9` | 7 | 1 | blocked_protocol 7 |
| [requests](https://github.com/psf/requests) | seen | `76dfda3` | 0 | 0 |  |
| [httpx](https://github.com/encode/httpx) | seen | `e347fb5` | 0 | 0 |  |
Core labels by class: change_code 193 (45%), blocked_protocol 145 (34%), upgrade_library 88 (21%), already_hybrid 3.
Unseen tier only: change_code 119, blocked_protocol 66, upgrade_library 41, already_hybrid 3.

By operation: load 184, sign 87, verify 66, keygen 47, key_exchange 19, encrypt 12, decrypt 12, config 2.
By algorithm: ANY 184, RSA 105, ECDSA 57, X25519 17, DSA 16, EdDSA 12, Ed25519 11, ECDH 10, DH 10, Ed448 4, X448 3.

**Balance caveat:** Salt (98) and Authlib (76) make up 41% of core labels. Salt is 70% change_code.
39 of Authlib's labels are joserfc `jwt.encode`/`decode`/`import_key` call sites, all
upgrade_library. Report per-repo or per-tier numbers next to the pooled ones.

## Judgment calls worth knowing

- **Salt master/minion RSA** (crypt.py, rsax931.py) is change_code, because Salt owns both ends of
  its protocol. Salt's own wrapper calls (`salt.crypt.PrivateKey.sign` in master.py,
  channel/server.py and elsewhere) are not labeled, per the v1 rule.
- **SSH key types** in Twisted Conch and asyncssh are change_code, the same as v1.2 paramiko.
  Classical kex is blocked_protocol. asyncssh's X25519/ECDH classes also compute the classical half
  of its hybrid kex. Those labels carry their classical class and a `decision` note.
- **SAML (pysaml2, python3-saml), Sigstore, DNSSEC, ACME, WebAuthn/FIDO, AWS SigV4a/DPoP and
  Ethereum** are blocked_protocol, because peers or the spec fix the algorithm.
- **JOSE JWS** in python-jose and Authlib (pyca paths) is change_code, because RFC 9964 registers
  ML-DSA. **JWE key management** (RSA/ECDH-ES) is blocked_protocol, because no PQ JWE algorithm is
  registered. Authlib's joserfc calls are upgrade_library.
- **oauthlib `common.py:277/286`** is upgrade_library, to match the v5 class probe (PyJWT has no ML-DSA).
- **pyOpenSSL `set_tmp_ecdh`/`load_tmp_dh`** is change_code. pyOpenSSL has no `set_groups`, and
  `set_tmp_ecdh` pins TLS to one classical curve. Type-agnostic loaders are upgrade_library
  (the linked OpenSSL decides).

```bash
bash clone_repos.sh ~/gt9
python ../evaluate.py --labels labels.yaml --repos-dir ~/gt9 --scanner-root ../../PQC
python ../evaluate.py --labels labels.yaml --repos-dir ~/gt9 --scanner-root ../../PQC --repos aiohttp ansible botocore django docker-py pyopenssl pysaml2 python-tuf python3-saml salt scrapy sigstore-python twisted urllib3 web3.py   # unseen tier
```

Rule from earlier sets: run the scanner on this set **once** after the fixes land, write
`RESULTS.md`, and treat v9 as tuned-on after that.
