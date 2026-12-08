#!/usr/bin/env bash
# Clone the v9-popular repos at the labeled commits (shallow fetch by sha). Usage: ./clone_repos.sh <target-dir>
set -euo pipefail
dest="${1:?target dir}"; mkdir -p "$dest"; cd "$dest"
while read -r dir url commit; do
  mkdir -p "$dir" && git -C "$dir" init -q && git -C "$dir" remote add origin "$url" 2>/dev/null || true
  git -C "$dir" fetch -q --depth 1 origin "$commit" && git -C "$dir" checkout -q FETCH_HEAD
done <<EOF2
aiohttp https://github.com/aio-libs/aiohttp 9129a460986afbe541518a23b724a19770c07e59
ansible https://github.com/ansible/ansible 439ded179564fd24b76b811545d57002da06a64e
botocore https://github.com/boto/botocore 3f4323cf9a96bfd70417325eb910f59b4bcbd3e7
django https://github.com/django/django 88a5954e4f3f97e2c19accc14a58ac1d9b2d9dfa
docker-py https://github.com/docker/docker-py 5eb575b01de0dee1e72294b4f70e02056eef331c
pyopenssl https://github.com/pyca/pyopenssl edd41a01e7853958afe578df97198400fc13c80f
pysaml2 https://github.com/IdentityPython/pysaml2 2fb5b50ad348e31f4847252c80261b89ccd9f053
python-tuf https://github.com/theupdateframework/python-tuf e7cfe1104beb45a385158b115347ca98133f7dbe
python3-saml https://github.com/SAML-Toolkits/python3-saml b1cdd1c2a8a1165a9af1a0fbcb44ed0f448b3652
salt https://github.com/saltstack/salt e1670d300d2f121ffe65eb6e862a489d19a33924
scrapy https://github.com/scrapy/scrapy d890731bd74d2da560df5d1e77e7004400fc1e82
sigstore-python https://github.com/sigstore/sigstore-python c98a5c4fa74492c9ba2db96f8c47c12adb8a9d05
twisted https://github.com/twisted/twisted d0d9334ecf88e1e5c30168864893856027da43d2
urllib3 https://github.com/urllib3/urllib3 90afd7d87cb348c16094cc24493971324be928a0
web3.py https://github.com/ethereum/web3.py 507d31eb1ebf579a6f6866b563adfd5557d81e83
asyncssh https://github.com/ronf/asyncssh 6e7b7ef2e541096a782b804644958a5340cdbdd0
authlib https://github.com/authlib/authlib 463ff2b3bd332bfabe92e188242820818d38b84a
python-jose https://github.com/mpdavis/python-jose 018b310ddb8b50dcfd09a0c152117835a21dd656
oauthlib https://github.com/oauthlib/oauthlib 179287a5f9067aac7b1c0d71c4c5e083ccbf58f2
dnspython https://github.com/rthalley/dnspython 8b9dc46a0e2c9ec6113694a454d03eb259220778
mitmproxy https://github.com/mitmproxy/mitmproxy ea511942c7c154cc50ea567546bc503ecac8684c
certbot https://github.com/certbot/certbot e615fe96b7e0e805fdb4ca352d2e8d9fcc1ee817
requests https://github.com/psf/requests 76dfda3dbbe33933fa68700320ad889a3b97aa6a
httpx https://github.com/encode/httpx e347fb5e93b91f7cf63a575f595f33db8d90fe20
EOF2
