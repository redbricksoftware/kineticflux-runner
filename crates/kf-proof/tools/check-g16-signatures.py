#!/usr/bin/env python3
"""Independent G16 wire-signature checker:
  - Google BigQuery OAuth2 RS256 JWT assertions (via openssl dgst -sha256 -verify)
  - Snowflake SQL API v2 KEYPAIR_JWT (SPKI SHA-256 fingerprint + RS256 via openssl)

Usage:
  python3 crates/kf-proof/tools/check-g16-signatures.py crates/kf-proof/recordings/g16 [rust-wire.jsonl]
"""
import base64
import collections
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from urllib.parse import parse_qsl, urlsplit


def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))


def load_test_rsa_pem():
    here = os.path.dirname(os.path.abspath(__file__))
    key_path = os.path.join(here, "record-connectors", "suites", "_test-rsa-key.mjs")
    src = open(key_path).read()
    m = re.search(r"const PRIV_B64 =(.*?);", src, re.S)
    b64 = "".join(re.findall(r"'([^']*)'", m.group(1)))
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    hdr = "-----BEGIN " + "PRIVATE KEY-----"
    ftr = "-----END " + "PRIVATE KEY-----"
    return "\n".join([hdr, *lines, ftr, ""])


_TEST_RSA_PEM = None


def resolve_pem(pem):
    global _TEST_RSA_PEM
    if pem == "$TEST_RSA_PRIVATE_KEY_PEM":
        if _TEST_RSA_PEM is None:
            _TEST_RSA_PEM = load_test_rsa_pem()
        return _TEST_RSA_PEM
    return pem


def verify_rs256_jwt_pem(jwt, pem):
    parts = jwt.split(".")
    if len(parts) != 3:
        return None, "jwt does not have 3 parts"
    hdr = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    if hdr.get("alg") != "RS256":
        return None, f"bad jwt alg: {hdr}"
    claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    sig = b64url_decode(parts[2])
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as kf, tempfile.NamedTemporaryFile(
        "wb", suffix=".pub"
    ) as pf, tempfile.NamedTemporaryFile("wb", suffix=".sig") as sf:
        kf.write(resolve_pem(pem))
        kf.flush()
        sf.write(sig)
        sf.flush()
        p1 = subprocess.run(["openssl", "pkey", "-in", kf.name, "-pubout", "-out", pf.name], capture_output=True)
        if p1.returncode != 0:
            return None, f"openssl pkey failed: {p1.stderr.decode()}"
        p2 = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", pf.name, "-signature", sf.name],
            input=signing_input,
            capture_output=True,
        )
        if p2.returncode != 0:
            return None, f"rs256 verify failed: {p2.stdout.decode()}{p2.stderr.decode()}"
        p3 = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", pf.name, "-outform", "DER"],
            capture_output=True,
        )
        fp = base64.b64encode(hashlib.sha256(p3.stdout).digest()).decode("ascii") if p3.returncode == 0 else None
    return (claims, fp), "ok"


def verify_bq_token(body, sa_json_str):
    sa = json.loads(sa_json_str)
    form = dict(parse_qsl(body.decode("utf-8"), keep_blank_values=True))
    if form.get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer":
        return f"bad grant_type: {form.get('grant_type')}"
    res, status = verify_rs256_jwt_pem(form.get("assertion", ""), sa["private_key"])
    if status != "ok":
        return status
    claims, _ = res
    if claims.get("iss") != sa.get("client_email"):
        return f"iss mismatch: {claims.get('iss')}"
    if claims.get("aud") != "https://oauth2.googleapis.com/token":
        return f"aud mismatch: {claims.get('aud')}"
    if claims.get("scope") != "https://www.googleapis.com/auth/bigquery":
        return f"scope mismatch: {claims.get('scope')}"
    if claims.get("exp", 0) - claims.get("iat", 0) != 3600:
        return f"exp-iat mismatch: {claims}"
    return "ok"


def verify_sf_jwt(headers, creds):
    H = {}
    for k, v in headers:
        H.setdefault(k.lower(), v)
    if H.get("x-snowflake-authorization-token-type") != "KEYPAIR_JWT":
        return "missing KEYPAIR_JWT header"
    auth = H.get("authorization", "")
    if not auth.startswith("Bearer "):
        return "not Bearer auth"
    res, status = verify_rs256_jwt_pem(auth[len("Bearer ") :], creds["privateKey"])
    if status != "ok":
        return status
    claims, fp = res
    acct = creds.get("account", "")
    if ".global" in acct.lower():
        acct_jwt = acct[: acct.lower().index(".global")].replace(".", "-").upper()
    elif "." in acct:
        acct_jwt = acct.split(".", 1)[0].upper()
    else:
        acct_jwt = acct.upper()
    qual = f"{acct_jwt}.{creds.get('username', '').upper()}"
    want_iss = f"{qual}.SHA256:{fp}"
    if claims.get("iss") != want_iss:
        return f"iss mismatch: got={claims.get('iss')} want={want_iss}"
    if claims.get("sub") != qual:
        return f"sub mismatch: got={claims.get('sub')} want={qual}"
    return "ok"


def show(title, results):
    counts = dict(collections.Counter(f"{kind}:{r.split(':')[0]}" for _, kind, r in results))
    print(title, counts)
    fails = [(c, k, r) for c, k, r in results if r != "ok"]
    for c, k, r in fails[:20]:
        print("  FAIL", c, k, r)
    return len(fails)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    rec_dir = sys.argv[1]
    node_res = []
    for f in sorted(glob.glob(rec_dir + "/bigquery.*.json")):
        d = json.load(open(f))
        comp = d["component"]
        for c in d["cases"]:
            creds = (c.get("connection") or {}).get("creds") or {}
            for r in c.get("requests") or []:
                sp = urlsplit(r["url"])
                if sp.netloc == "oauth2.googleapis.com" and sp.path == "/token":
                    b = base64.b64decode(r.get("bodyBase64") or "")
                    node_res.append((f"{comp}::{c['name']}", "bq_jwt", verify_bq_token(b, creds.get("serviceAccountJson", ""))))
    errs = show("Node G16 BigQuery recordings", node_res)
    if len(sys.argv) >= 3:
        rust_res = []
        for line in open(sys.argv[2]):
            g = json.loads(line)
            comp = g["c"].split("::", 1)[0]
            if comp.startswith("bigquery.") and g["target"].partition("?")[0] == "/token":
                rust_res.append((g["c"], "bq_jwt", verify_bq_token(bytes.fromhex(g["body"]), (g.get("creds") or {}).get("serviceAccountJson", ""))))
            elif comp.startswith("snowflake."):
                rust_res.append((g["c"], "sf_jwt", verify_sf_jwt(g["headers"], g.get("creds") or {})))
        errs += show("Rust G16 wire", rust_res)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
