#!/usr/bin/env python3
"""Independent AWS SigV4 (and S3 presigned URL) wire-signature checker for G14.

Verifies Node recorded requests first, then (optionally) Rust wire dump JSONL lines.
Usage:
  python3 crates/kf-proof/tools/check-aws-signatures.py crates/kf-proof/recordings/g14 [rust-wire.jsonl]
"""
import base64
import collections
import glob
import hashlib
import hmac
import json
import sys
from urllib.parse import quote, unquote_to_bytes

q = lambda b: quote(b, safe="-_.~")


def h(k, m):
    return hmac.new(k, m.encode("utf-8", "surrogateescape"), hashlib.sha256).digest()


def verify(method, target, headers, body, secret, host=None):
    H = {}
    for k, v in headers:
        H.setdefault(k.lower(), v)
    a = H.get("authorization", "")
    if not a.startswith("AWS4-HMAC"):
        return None
    p = dict(x.split("=", 1) for x in a[len("AWS4-HMAC-SHA256 ") :].split(", "))
    ak, d, region, svc, _ = p["Credential"].split("/", 4)
    if host:
        H["host"] = host
    path, _, qs = target.partition("?")
    uri = path if svc == "s3" else "/".join(q(seg.encode()) for seg in path.split("/"))
    pr = []
    for x in qs.split("&") if qs else []:
        k, _, v = x.partition("=")
        pr.append((q(unquote_to_bytes(k)), q(unquote_to_bytes(v))))
    cq = "&".join(f"{k}={v}" for k, v in sorted(pr))
    names = p["SignedHeaders"].split(";")
    for n in names:
        if n not in H:
            return "signed header missing: " + n
    ch = "".join(f"{n}:{' '.join(H[n].split())}\n" for n in names)
    real = hashlib.sha256(body).hexdigest()
    ph = H.get("x-amz-content-sha256", real)
    if ph not in (real, "UNSIGNED-PAYLOAD") and not ph.startswith("STREAMING"):
        return "body hash wrong"
    must = [n for n in H if n.startswith("x-amz-") and n not in names]
    cr = "\n".join([method, uri, cq, ch, p["SignedHeaders"], ph])
    k = ("AWS4" + secret).encode()
    for z in (d, region, svc, "aws4_request"):
        k = h(k, z)
    sts = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            H["x-amz-date"],
            f"{d}/{region}/{svc}/aws4_request",
            hashlib.sha256(cr.encode("utf-8", "surrogateescape")).hexdigest(),
        ]
    )
    if hmac.new(k, sts.encode(), hashlib.sha256).hexdigest() != p["Signature"]:
        return "signature wrong"
    return "x-amz not signed: " + ",".join(must) if must else "ok"


def show(title, results):
    counts = dict(collections.Counter((r.split(":")[0] if r else "no sigv4") for _, r in results))
    print(title, counts)
    by = collections.defaultdict(list)
    for c, r in results:
        if r and r != "ok":
            by[c.split("::")[0] + " " + r].append(c.split("::")[1])
    for k, v in list(by.items())[:25]:
        print("  ", k, len(v), v[:4])
    return len(by)


def sec(conn):
    return ((conn or {}).get("creds") or {}).get("secretAccessKey") or ""


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    rec_dir = sys.argv[1]
    node_res = []
    hosts = collections.defaultdict(set)
    for f in sorted(glob.glob(rec_dir + "/*.json")):
        d = json.load(open(f))
        for c in d["cases"]:
            for r in c.get("requests") or []:
                u = r["url"].split("://", 1)[1]
                host, _, t = u.partition("/")
                hosts[d["component"] + "::" + c["name"]].add(host)
                b = base64.b64decode(r.get("bodyBase64") or "")
                try:
                    res = verify(
                        r["method"], "/" + t, r["headers"], b, str(sec(c.get("connection"))).strip(), host
                    )
                    node_res.append((d["component"] + "::" + c["name"], res))
                except Exception as e:
                    node_res.append((d["component"] + "::" + c["name"], "ERR " + repr(e)))
    errs = show("Node G14 recordings", node_res)
    if len(sys.argv) >= 3:
        rust_res = []
        for line in open(sys.argv[2]):
            g = json.loads(line)
            if not any(k.lower() == "authorization" and v.startswith("AWS4-HMAC") for k, v in g["headers"]):
                continue
            cand_hosts = [g["host"]] if g.get("host") else (sorted(hosts.get(g["c"])) or [None])
            res_set = set()
            for ho in cand_hosts:
                try:
                    res_set.add(
                        verify(
                            g["method"],
                            g["target"],
                            g["headers"],
                            bytes.fromhex(g["body"]),
                            str((g.get("creds") or {}).get("secretAccessKey") or "").strip(),
                            ho,
                        )
                        or "no sigv4"
                    )
                except Exception as e:
                    res_set.add("ERR " + repr(e))
            rust_res.append((g["c"], "ok" if "ok" in res_set else sorted(res_set)[0]))
        errs += show("Rust G14 wire", rust_res)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
