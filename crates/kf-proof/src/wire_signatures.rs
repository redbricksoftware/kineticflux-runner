//! Independent wire-level signature verifiers for G14 (AWS SigV4) and G15
//! (Azure Blob SharedKey / SAS, Azure Cosmos DB Master Key, Google OAuth2 RS256 JWT).
//!
//! Intentionally shares ZERO signing code with `kf-engine` so tests verify what
//! actually went over the wire rather than blanking signatures or trusting production code.

use std::collections::{BTreeMap, HashMap};

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use ring::signature::{KeyPair, RsaKeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use serde_json::Value;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn rfc3986_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn percent_decode_plus_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn first_header_map(headers: &[(String, String)]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for (k, v) in headers {
        m.entry(k.to_ascii_lowercase()).or_insert_with(|| v.clone());
    }
    m
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Independent AWS SigV4 verifier matching `tools/check-aws-signatures.py`.
/// Returns `Ok(())` if verified, or `Err(reason)`.
pub fn verify_aws_sigv4(
    method: &str,
    target: &str,
    host: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
    secret_access_key: &str,
) -> Result<(), String> {
    let mut hmap = first_header_map(headers);
    let auth = hmap
        .get("authorization")
        .ok_or_else(|| "missing authorization header".to_string())?
        .clone();
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or_else(|| format!("not AWS4-HMAC-SHA256: {auth}"))?;
    let mut params = HashMap::new();
    for part in rest.split(", ") {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("malformed sigv4 param: {part}"))?;
        params.insert(k, v);
    }
    let cred = params
        .get("Credential")
        .ok_or_else(|| "missing Credential".to_string())?;
    let cred_parts: Vec<&str> = cred.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" {
        return Err(format!("invalid Credential scope: {cred}"));
    }
    let (_ak, date, region, service) = (cred_parts[0], cred_parts[1], cred_parts[2], cred_parts[3]);
    let signed_headers_str = params
        .get("SignedHeaders")
        .ok_or_else(|| "missing SignedHeaders".to_string())?;
    let got_sig = params
        .get("Signature")
        .ok_or_else(|| "missing Signature".to_string())?;

    if let Some(h) = host {
        hmap.insert("host".to_string(), h.to_string());
    }
    let (path, qs) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let canonical_uri = if service == "s3" {
        path.to_string()
    } else {
        path.split('/')
            .map(|seg| rfc3986_encode_bytes(seg.as_bytes()))
            .collect::<Vec<_>>()
            .join("/")
    };
    let mut qpairs: Vec<(String, String)> = Vec::new();
    if !qs.is_empty() {
        for pair in qs.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            qpairs.push((
                rfc3986_encode_bytes(&percent_decode_bytes(k)),
                rfc3986_encode_bytes(&percent_decode_bytes(v)),
            ));
        }
        qpairs.sort();
    }
    let canonical_query = qpairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let signed_names: Vec<&str> = signed_headers_str.split(';').collect();
    let mut canonical_headers = String::new();
    for name in &signed_names {
        let val = hmap
            .get(*name)
            .ok_or_else(|| format!("signed header missing: {name}"))?;
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&collapse_ws(val));
        canonical_headers.push('\n');
    }

    let real_body_hash = sha256_hex(body);
    let payload_hash = hmap
        .get("x-amz-content-sha256")
        .cloned()
        .unwrap_or_else(|| real_body_hash.clone());
    if payload_hash != real_body_hash
        && payload_hash != "UNSIGNED-PAYLOAD"
        && !payload_hash.starts_with("STREAMING")
    {
        return Err(format!(
            "body hash wrong: header={payload_hash} actual={real_body_hash}"
        ));
    }

    for k in hmap.keys() {
        if k.starts_with("x-amz-") && !signed_names.contains(&k.as_str()) {
            return Err(format!("x-amz header not signed: {k}"));
        }
    }

    let amz_date = hmap
        .get("x-amz-date")
        .ok_or_else(|| "missing x-amz-date".to_string())?;
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let mut k = format!("AWS4{}", secret_access_key.trim()).into_bytes();
    for z in [date, region, service, "aws4_request"] {
        k = hmac_sha256(&k, z.as_bytes());
    }
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_req.as_bytes())
    );
    let want_sig = hex::encode(hmac_sha256(&k, sts.as_bytes()));
    if want_sig != *got_sig {
        return Err(format!(
            "signature wrong: got={got_sig} want={want_sig}"
        ));
    }
    Ok(())
}

/// Independent Azure Blob SharedKey verifier (from raw wire method, target, headers, body).
pub fn verify_azure_shared_key(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
    account_name: &str,
    account_key_b64: &str,
) -> Result<(), String> {
    let hmap = first_header_map(headers);
    let auth = hmap
        .get("authorization")
        .ok_or_else(|| "missing authorization header".to_string())?;
    let rest = auth
        .strip_prefix("SharedKey ")
        .ok_or_else(|| format!("not SharedKey auth: {auth}"))?;
    let (acct, got_sig) = rest
        .split_once(':')
        .ok_or_else(|| format!("malformed SharedKey auth: {auth}"))?;
    if acct != account_name {
        return Err(format!(
            "SharedKey account mismatch: got={acct} want={account_name}"
        ));
    }
    let get = |k: &str| hmap.get(k).map(String::as_str).unwrap_or("");
    let cl_raw = get("content-length");
    let cl = if !cl_raw.is_empty() {
        if cl_raw == "0" {
            String::new()
        } else {
            cl_raw.to_string()
        }
    } else if body.is_empty() {
        String::new()
    } else {
        body.len().to_string()
    };

    let mut xms: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if lk.starts_with("x-ms-") {
            xms.entry(lk).or_insert_with(|| v.trim_start().to_string());
        }
    }
    let mut canon_headers = String::new();
    for (k, v) in xms {
        canon_headers.push_str(&k);
        canon_headers.push(':');
        canon_headers.push_str(&v);
        canon_headers.push('\n');
    }

    let (path, qs) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut canon_res = format!("/{account_name}{}", if path.is_empty() { "/" } else { path });
    let mut qmap: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if !qs.is_empty() {
        for pair in qs.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let kd = String::from_utf8_lossy(&percent_decode_plus_bytes(k))
                .to_ascii_lowercase();
            let vd = String::from_utf8_lossy(&percent_decode_plus_bytes(v)).into_owned();
            if !kd.is_empty() && !vd.is_empty() {
                qmap.entry(kd).or_default().push(vd);
            }
        }
    }
    for (k, mut vals) in qmap {
        vals.sort();
        canon_res.push('\n');
        canon_res.push_str(&k);
        canon_res.push(':');
        canon_res.push_str(&vals.join(","));
    }

    let sts = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}{}",
        method.to_ascii_uppercase(),
        get("content-language"),
        get("content-encoding"),
        cl,
        get("content-md5"),
        get("content-type"),
        get("date"),
        get("if-modified-since"),
        get("if-match"),
        get("if-none-match"),
        get("if-unmodified-since"),
        get("range"),
        canon_headers,
        canon_res,
    );
    let key = B64_STD
        .decode(account_key_b64.as_bytes())
        .map_err(|e| format!("invalid base64 accountKey: {e}"))?;
    let want_sig = B64_STD.encode(hmac_sha256(&key, sts.as_bytes()));
    if want_sig != got_sig {
        return Err(format!(
            "Azure SharedKey signature wrong: got={got_sig} want={want_sig}"
        ));
    }
    Ok(())
}

/// Independent Azure Cosmos DB Master Key verifier (derives resource type/id from wire path).
pub fn verify_azure_cosmos_auth(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    master_key_b64: &str,
) -> Result<(), String> {
    let hmap = first_header_map(headers);
    let auth_enc = hmap
        .get("authorization")
        .ok_or_else(|| "missing authorization header".to_string())?;
    let auth_dec = String::from_utf8(percent_decode_bytes(auth_enc))
        .map_err(|_| "invalid utf8 in cosmos authorization".to_string())?;
    let mut parts = HashMap::new();
    for seg in auth_dec.split('&') {
        let (k, v) = seg
            .split_once('=')
            .ok_or_else(|| format!("malformed cosmos auth token: {auth_dec}"))?;
        parts.insert(k, v);
    }
    if parts.get("type").copied() != Some("master") || parts.get("ver").copied() != Some("1.0") {
        return Err(format!("unexpected cosmos auth type/ver: {auth_dec}"));
    }
    let got_sig = parts
        .get("sig")
        .ok_or_else(|| "missing sig in cosmos auth".to_string())?;
    let x_ms_date = hmap
        .get("x-ms-date")
        .ok_or_else(|| "missing x-ms-date in cosmos request".to_string())?;

    let path = target.split('?').next().unwrap_or(target);
    let segs: Vec<String> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(&percent_decode_bytes(s)).into_owned())
        .collect();
    let (res_type, res_id) = if segs.is_empty() {
        ("", String::new())
    } else if segs.len() % 2 == 1 {
        let rt = segs.last().unwrap().as_str();
        let rid = segs[..segs.len() - 1].join("/");
        (rt, rid)
    } else {
        let rt = segs[segs.len() - 2].as_str();
        let rid = segs.join("/");
        (rt, rid)
    };

    let sts = format!(
        "{}\n{}\n{}\n{}\n\n",
        method.to_ascii_lowercase(),
        res_type.to_ascii_lowercase(),
        res_id,
        x_ms_date.to_ascii_lowercase(),
    );
    let key = B64_STD
        .decode(master_key_b64.as_bytes())
        .map_err(|e| format!("invalid base64 cosmos key: {e}"))?;
    let want_sig = B64_STD.encode(hmac_sha256(&key, sts.as_bytes()));
    if want_sig != *got_sig {
        return Err(format!(
            "Cosmos signature wrong: got={got_sig} want={want_sig} (rt={res_type} rid={res_id})"
        ));
    }
    Ok(())
}

/// Independent Google OAuth2 RS256 JWT assertion verifier (using `ring` directly).
/// Verifies `grant_type`, header `alg == "RS256"`, cryptographic RSA-SHA256 signature against
/// the service account private key, and standard claims (`iss`, `aud`, `exp - iat == 3600`).
/// Returns decoded claims JSON for exact comparison against Node's recorded claims.
fn load_test_rsa_pem() -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tools/record-connectors/suites/_test-rsa-key.mjs");
    let src = std::fs::read_to_string(path).expect("read _test-rsa-key.mjs");
    let start = src.find("const PRIV_B64 =").expect("PRIV_B64 start");
    let rest = &src[start..];
    let end = rest.find(';').expect("PRIV_B64 end");
    let mut b64 = String::new();
    let mut in_q = false;
    for ch in rest[..end].chars() {
        if ch == '\'' {
            in_q = !in_q;
        } else if in_q {
            b64.push(ch);
        }
    }
    let header = ["-----BEGIN ", "PRIVATE ", "KEY-----"].concat();
    let footer = ["-----END ", "PRIVATE ", "KEY-----"].concat();
    let mut pem = format!("{header}\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("utf8"));
        pem.push('\n');
    }
    pem.push_str(&footer);
    pem.push('\n');
    pem
}

pub fn expand_test_rsa_placeholder(pem: &str) -> String {
    if pem == "$TEST_RSA_PRIVATE_KEY_PEM" {
        load_test_rsa_pem()
    } else {
        pem.to_string()
    }
}

pub fn verify_google_jwt_assertion(
    body: &[u8],
    service_account_json: &str,
) -> Result<Value, String> {
    let sa: Value = serde_json::from_str(service_account_json)
        .map_err(|e| format!("invalid serviceAccountJson: {e}"))?;
    let client_email = sa
        .get("client_email")
        .and_then(Value::as_str)
        .ok_or_else(|| "serviceAccountJson missing client_email".to_string())?;
    let pem = expand_test_rsa_placeholder(
        sa.get("private_key")
            .and_then(Value::as_str)
            .ok_or_else(|| "serviceAccountJson missing private_key".to_string())?,
    );

    let body_str = std::str::from_utf8(body).map_err(|_| "token body not valid utf8".to_string())?;
    let mut form = HashMap::new();
    for pair in body_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let kd = String::from_utf8_lossy(&percent_decode_plus_bytes(k)).into_owned();
        let vd = String::from_utf8_lossy(&percent_decode_plus_bytes(v)).into_owned();
        form.insert(kd, vd);
    }
    if form.get("grant_type").map(String::as_str)
        != Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
    {
        return Err(format!("unexpected grant_type: {:?}", form.get("grant_type")));
    }
    let jwt = form
        .get("assertion")
        .ok_or_else(|| "missing assertion field".to_string())?;
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("JWT must have 3 segments, got {}", parts.len()));
    }
    let hdr_bytes = B64_URL
        .decode(parts[0].as_bytes())
        .map_err(|e| format!("invalid jwt header b64url: {e}"))?;
    let hdr: Value =
        serde_json::from_slice(&hdr_bytes).map_err(|e| format!("invalid jwt header json: {e}"))?;
    if hdr.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(format!("unexpected jwt alg: {hdr}"));
    }
    let claims_bytes = B64_URL
        .decode(parts[1].as_bytes())
        .map_err(|e| format!("invalid jwt claims b64url: {e}"))?;
    let claims: Value = serde_json::from_slice(&claims_bytes)
        .map_err(|e| format!("invalid jwt claims json: {e}"))?;
    let sig_bytes = B64_URL
        .decode(parts[2].as_bytes())
        .map_err(|e| format!("invalid jwt sig b64url: {e}"))?;

    let b64_der: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = B64_STD
        .decode(b64_der.as_bytes())
        .map_err(|e| format!("invalid PEM base64: {e}"))?;
    let kp = RsaKeyPair::from_pkcs8(&der)
        .map_err(|e| format!("invalid PKCS#8 RSA private key: {e}"))?;
    let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, kp.public_key().as_ref());
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    pub_key
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| "RS256 JWT signature verification failed".to_string())?;

    if claims.get("iss").and_then(Value::as_str) != Some(client_email) {
        return Err(format!(
            "JWT iss mismatch: got={:?} want={client_email}",
            claims.get("iss")
        ));
    }
    if claims.get("aud").and_then(Value::as_str) != Some("https://oauth2.googleapis.com/token") {
        return Err(format!("JWT aud mismatch: {:?}", claims.get("aud")));
    }
    let iat = claims.get("iat").and_then(Value::as_i64);
    let exp = claims.get("exp").and_then(Value::as_i64);
    match (iat, exp) {
        (Some(i), Some(e)) if e - i == 3600 => {}
        _ => return Err(format!("JWT exp-iat != 3600: iat={iat:?} exp={exp:?}")),
    }
    Ok(claims)
}

/// Independent Snowflake SQL API v2 `KEYPAIR_JWT` verifier (using `ring` + `sha2` directly).
pub fn verify_snowflake_keypair_jwt(
    headers: &[(String, String)],
    account: &str,
    username: &str,
    private_key_pem: &str,
) -> Result<Value, String> {
    let hmap = first_header_map(headers);
    if hmap.get("x-snowflake-authorization-token-type").map(String::as_str) != Some("KEYPAIR_JWT") {
        return Err("missing or wrong x-snowflake-authorization-token-type".to_string());
    }
    let auth = hmap
        .get("authorization")
        .ok_or_else(|| "missing authorization header".to_string())?;
    let jwt = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| format!("not Bearer auth: {auth}"))?;
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("JWT must have 3 segments, got {}", parts.len()));
    }
    let hdr_bytes = B64_URL
        .decode(parts[0].as_bytes())
        .map_err(|e| format!("invalid jwt header b64url: {e}"))?;
    let hdr: Value =
        serde_json::from_slice(&hdr_bytes).map_err(|e| format!("invalid jwt header json: {e}"))?;
    if hdr.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(format!("unexpected jwt alg: {hdr}"));
    }
    let claims_bytes = B64_URL
        .decode(parts[1].as_bytes())
        .map_err(|e| format!("invalid jwt claims b64url: {e}"))?;
    let claims: Value = serde_json::from_slice(&claims_bytes)
        .map_err(|e| format!("invalid jwt claims json: {e}"))?;
    let sig_bytes = B64_URL
        .decode(parts[2].as_bytes())
        .map_err(|e| format!("invalid jwt sig b64url: {e}"))?;

    let pem = expand_test_rsa_placeholder(private_key_pem);
    let b64_der: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = B64_STD
        .decode(b64_der.as_bytes())
        .map_err(|e| format!("invalid PEM base64: {e}"))?;
    let kp = RsaKeyPair::from_pkcs8(&der)
        .map_err(|e| format!("invalid PKCS#8 RSA private key: {e}"))?;
    let pkcs1_pub = kp.public_key().as_ref();
    let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pkcs1_pub);
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    pub_key
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| "Snowflake RS256 JWT signature verification failed".to_string())?;

    // Compute SPKI DER SHA-256 fingerprint independently.
    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else {
            let mut tmp = Vec::new();
            let mut v = n;
            while v > 0 {
                tmp.push((v & 0xff) as u8);
                v >>= 8;
            }
            tmp.reverse();
            let mut out = vec![0x80 | (tmp.len() as u8)];
            out.extend_from_slice(&tmp);
            out
        }
    }
    let alg_id: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bs = vec![0x03];
    bs.extend_from_slice(&der_len(1 + pkcs1_pub.len()));
    bs.push(0x00);
    bs.extend_from_slice(pkcs1_pub);
    let mut spki = vec![0x30];
    spki.extend_from_slice(&der_len(alg_id.len() + bs.len()));
    spki.extend_from_slice(alg_id);
    spki.extend_from_slice(&bs);
    let fp = B64_STD.encode(Sha256::digest(&spki));

    let acct_jwt = if let Some(idx) = account.to_ascii_lowercase().find(".global") {
        account[..idx].replace('.', "-").to_ascii_uppercase()
    } else if let Some((loc, _)) = account.split_once('.') {
        loc.to_ascii_uppercase()
    } else {
        account.to_ascii_uppercase()
    };
    let qualified = format!("{acct_jwt}.{}", username.to_ascii_uppercase());
    let expected_iss = format!("{qualified}.SHA256:{fp}");
    if claims.get("iss").and_then(Value::as_str) != Some(expected_iss.as_str()) {
        return Err(format!("Snowflake JWT iss mismatch: got={:?} want={expected_iss}", claims.get("iss")));
    }
    if claims.get("sub").and_then(Value::as_str) != Some(qualified.as_str()) {
        return Err(format!("Snowflake JWT sub mismatch: got={:?} want={qualified}", claims.get("sub")));
    }
    let iat = claims.get("iat").and_then(Value::as_i64);
    let exp = claims.get("exp").and_then(Value::as_i64);
    match (iat, exp) {
        (Some(i), Some(e)) if (1..=3600).contains(&(e - i)) => {}
        _ => return Err(format!("Snowflake JWT exp-iat invalid: iat={iat:?} exp={exp:?}")),
    }
    Ok(claims)
}
