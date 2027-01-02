#!/usr/bin/env python3
"""Independent G15 wire-signature checker:
  - Azure Blob Storage SharedKey Authorization header
  - Azure Blob Storage Service SAS URL (output.url)
  - Azure Cosmos DB Master Key Authorization header
  - Google OAuth2 RS256 JWT assertion (verified via openssl dgst -sha256 -verify)

Verifies Node recorded requests first, then (optionally) Rust wire dump JSONL lines.
Usage:
  python3 crates/kf-proof/tools/check-g15-signatures.py crates/kf-proof/recordings/g15 [rust-wire.jsonl]
"""
import base64
import collections
import glob
import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
from urllib.parse import parse_qsl, unquote, unquote_to_bytes, urlsplit


def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))


def verify_azure_shared_key(method, target, headers, body, account, key_b64):
    H = {}
    for k, v in headers:
        H.setdefault(k.lower(), v)
    auth = H.get("authorization", "")
    if not auth.startswith("SharedKey "):
        return "not SharedKey"
    acct, sep, got_sig = auth[len("SharedKey ") :].partition(":")
    if not sep or acct != account:
        return f"account mismatch: {acct} != {account}"
    cl = H.get("content-length", "")
    if cl == "0":
        cl = ""
    elif not cl and body:
        cl = str(len(body))
    xms = {}
    for k, v in headers:
        lk = k.lower()
        if lk.startswith("x-ms-") and lk not in xms:
            xms[lk] = v.lstrip()
    canon_hdrs = "".join(f"{k}:{xms[k]}\n" for k in sorted(xms))
    path, _, qs = target.partition("?")
    canon_res = f"/{account}{path or '/'}"
    qmap = collections.defaultdict(list)
    for k, v in parse_qsl(qs, keep_blank_values=False):
        qmap[k.lower()].append(v)
    for k in sorted(qmap):
        canon_res += f"\n{k}:{','.join(sorted(qmap[k]))}"
    sts = "\n".join(
        [
            method.upper(),
            H.get("content-language", ""),
            H.get("content-encoding", ""),
            cl,
            H.get("content-md5", ""),
            H.get("content-type", ""),
            H.get("date", ""),
            H.get("if-modified-since", ""),
            H.get("if-match", ""),
            H.get("if-none-match", ""),
            H.get("if-unmodified-since", ""),
            H.get("range", ""),
            canon_hdrs + canon_res,
        ]
    )
    want_sig = base64.b64encode(
        hmac.new(base64.b64decode(key_b64), sts.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return "ok" if want_sig == got_sig else f"sharedkey wrong: got={got_sig} want={want_sig}"


def verify_azure_sas_url(url, account, key_b64):
    sp = urlsplit(url)
    q = dict(parse_qsl(sp.query, keep_blank_values=True))
    if "sig" not in q:
        return "missing sas sig"
    canon_name = f"/blob/{account}{unquote(sp.path)}"
    sts = "\n".join(
        [
            q.get("sp", ""),
            q.get("st", ""),
            q.get("se", ""),
            canon_name,
            q.get("si", ""),
            q.get("sip", ""),
            q.get("spr", ""),
            q.get("sv", ""),
            q.get("sr", ""),
            q.get("snapshot", ""),
            q.get("ses", ""),
            q.get("rscc", ""),
            q.get("rscd", ""),
            q.get("rsce", ""),
            q.get("rscl", ""),
            q.get("rsct", ""),
        ]
    )
    want_sig = base64.b64encode(
        hmac.new(base64.b64decode(key_b64), sts.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return "ok" if want_sig == q["sig"] else f"sas wrong: got={q['sig']} want={want_sig}"


def verify_cosmos_auth(method, target, headers, key_b64):
    H = {}
    for k, v in headers:
        H.setdefault(k.lower(), v)
    auth_raw = H.get("authorization", "")
    auth_dec = unquote_to_bytes(auth_raw).decode("utf-8")
    parts = dict(p.split("=", 1) for p in auth_dec.split("&") if "=" in p)
    if parts.get("type") != "master" or parts.get("ver") != "1.0" or "sig" not in parts:
        return f"bad cosmos auth: {auth_dec}"
    path = target.partition("?")[0]
    segs = [unquote(s) for s in path.strip("/").split("/") if s]
    if not segs:
        rt, rid = "", ""
    elif len(segs) % 2 == 1:
        rt, rid = segs[-1], "/".join(segs[:-1])
    else:
        rt, rid = segs[-2], "/".join(segs)
    xdate = H.get("x-ms-date", "")
    sts = f"{method.lower()}\n{rt.lower()}\n{rid}\n{xdate.lower()}\n\n"
    want_sig = base64.b64encode(
        hmac.new(base64.b64decode(key_b64), sts.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return "ok" if want_sig == parts["sig"] else f"cosmos wrong: got={parts['sig']} want={want_sig}"


def load_test_rsa_pem():
    import os, re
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


def verify_google_jwt(body, sa_json_str):
    sa = json.loads(sa_json_str)
    form = dict(parse_qsl(body.decode("utf-8"), keep_blank_values=True))
    if form.get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer":
        return f"bad grant_type: {form.get('grant_type')}"
    jwt = form.get("assertion", "")
    parts = jwt.split(".")
    if len(parts) != 3:
        return "jwt does not have 3 parts"
    hdr = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    if hdr.get("alg") != "RS256":
        return f"bad jwt alg: {hdr}"
    claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    if claims.get("iss") != sa.get("client_email"):
        return f"iss mismatch: {claims.get('iss')}"
    if claims.get("aud") != "https://oauth2.googleapis.com/token":
        return f"aud mismatch: {claims.get('aud')}"
    if claims.get("exp", 0) - claims.get("iat", 0) != 3600:
        return f"exp-iat mismatch: {claims}"
    sig = b64url_decode(parts[2])
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as kf, tempfile.NamedTemporaryFile(
        "wb", suffix=".pub"
    ) as pf, tempfile.NamedTemporaryFile("wb", suffix=".sig") as sf:
        kf.write(resolve_pem(sa["private_key"]))
        kf.flush()
        sf.write(sig)
        sf.flush()
        p1 = subprocess.run(
            ["openssl", "pkey", "-in", kf.name, "-pubout", "-out", pf.name],
            capture_output=True,
        )
        if p1.returncode != 0:
            return f"openssl pkey failed: {p1.stderr.decode()}"
        p2 = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", pf.name, "-signature", sf.name],
            input=signing_input,
            capture_output=True,
        )
        return "ok" if p2.returncode == 0 else f"rs256 verify failed: {p2.stdout.decode()}{p2.stderr.decode()}"


def classify_req(comp, method, target, headers, body, creds):
    if comp.startswith("azure-blob."):
        return (
            "azure_shared_key",
            verify_azure_shared_key(
                method, target, headers, body, creds.get("accountName", ""), creds.get("accountKey", "")
            ),
        )
    if comp.startswith("azure-cosmos-db."):
        return (
            "azure_cosmos",
            verify_cosmos_auth(method, target, headers, creds.get("key", "")),
        )
    if comp.startswith("gcs.") and target.partition("?")[0] == "/token":
        return (
            "google_jwt",
            verify_google_jwt(body, creds.get("serviceAccountJson", "")),
        )
    return None, None


def show(title, results):
    counts = dict(collections.Counter(f"{kind}:{r.split(':')[0]}" for _, kind, r in results))
    print(title, counts)
    fails = [(c, kind, r) for c, kind, r in results if r != "ok"]
    for c, kind, r in fails[:25]:
        print("  FAIL", c, kind, r)
    return len(fails)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    rec_dir = sys.argv[1]
    node_res = []
    for f in sorted(glob.glob(rec_dir + "/*.json")):
        d = json.load(open(f))
        comp = d["component"]
        for c in d["cases"]:
            creds = (c.get("connection") or {}).get("creds") or {}
            cname = f"{comp}::{c['name']}"
            if comp == "azure-blob.azure_blob_signed_url" and c["outcome"]["status"] == "ok":
                out = json.loads(c["outcome"]["output"]) if isinstance(c["outcome"]["output"], str) else c["outcome"]["output"]
                if "url" in out:
                    node_res.append((cname, "azure_sas", verify_azure_sas_url(out["url"], creds.get("accountName", ""), creds.get("accountKey", ""))))
            for r in c.get("requests") or []:
                sp = urlsplit(r["url"])
                target = sp.path + (f"?{sp.query}" if sp.query else "")
                b = base64.b64decode(r.get("bodyBase64") or "")
                try:
                    kind, res = classify_req(comp, r["method"], target, r["headers"], b, creds)
                    if kind:
                        node_res.append((cname, kind, res))
                except Exception as e:
                    node_res.append((cname, "err", repr(e)))
    errs = show("Node G15 recordings", node_res)
    if len(sys.argv) >= 3:
        rust_res = []
        for line in open(sys.argv[2]):
            g = json.loads(line)
            comp = g["c"].split("::", 1)[0]
            try:
                kind, res = classify_req(
                    comp,
                    g["method"],
                    g["target"],
                    g["headers"],
                    bytes.fromhex(g["body"]),
                    g.get("creds") or {},
                )
                if kind:
                    rust_res.append((g["c"], kind, res))
            except Exception as e:
                rust_res.append((g["c"], "err", repr(e)))
        errs += show("Rust G15 wire", rust_res)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
