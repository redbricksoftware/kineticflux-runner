//! Private keys in the PEM files of older OpenSSH and OpenSSL versions. `russh` reads the keys themselves, and of the protected ones
//! only RSA with AES-128. Node's `ssh2` also reads the others, so they are unlocked here first.

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt as _, KeyIvInit as _};
use md5::{Digest as _, Md5};
use russh::keys::{decode_secret_key, PrivateKey};

const LOCKED: &str = "Encrypted OpenSSH private key detected, but no passphrase given";
const BAD_PASSPHRASE: &str = "Malformed OpenSSH private key. Bad passphrase?";

/// Reads a private key. A passphrase for a key without one is ignored, as in Node.
pub fn private_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey, String> {
    let pem = pem.trim().lines().map(str::trim_end).collect::<Vec<_>>().join("\n");
    let passphrase = passphrase.filter(|passphrase| !passphrase.is_empty());
    let read = |pem: &str, passphrase: Option<&str>| decode_secret_key(pem, passphrase).map_err(|e| e.to_string());
    let kind = pem.strip_prefix("-----BEGIN ").and_then(|rest| rest.split_once(" PRIVATE KEY-----\n"));
    let Some((kind @ ("RSA" | "EC" | "DSA"), _)) = kind else {
        let protects_itself = !pem.starts_with("-----BEGIN PRIVATE KEY-----");
        return read(&pem, passphrase.filter(|_| protects_itself));
    };
    if kind == "DSA" {
        return Err("Keys of the type DSA are no longer supported. Create an Ed25519 key with `ssh-keygen -t ed25519`".into());
    }
    let Some((_, plain)) = unlocked_der(&pem, passphrase)? else {
        return read(&pem, None);
    };
    read(&format!("-----BEGIN {kind} PRIVATE KEY-----\n{}\n-----END {kind} PRIVATE KEY-----", B64_STD.encode(plain)), None)
        .map_err(|_| BAD_PASSPHRASE.into())
}

/// The kind and the content of a key of the old form that is protected with a passphrase. `None` for all others.
pub(crate) fn unlocked_der<'a>(pem: &'a str, passphrase: Option<&str>) -> Result<Option<(&'a str, Vec<u8>)>, String> {
    let found = pem.strip_prefix("-----BEGIN ").and_then(|rest| rest.split_once(" PRIVATE KEY-----"));
    let Some((kind @ ("RSA" | "EC"), rest)) = found else { return Ok(None) };
    let Some(protection) = rest.lines().find_map(|line| line.trim_end().strip_prefix("DEK-Info:")) else {
        return Ok(None);
    };
    let passphrase = passphrase.ok_or(LOCKED)?;
    let (cipher, iv) = protection.trim().split_once(',').ok_or("Malformed encrypted OpenSSH private key")?;
    let iv = hex::decode(iv.trim()).map_err(|_| "Malformed encrypted OpenSSH private key")?;
    let body: String = rest.lines().map(str::trim_end).take_while(|line| !line.starts_with("-----END ")).filter(|line| !line.contains(':')).collect();
    let body = B64_STD.decode(body).map_err(|_| "Malformed encrypted OpenSSH private key")?;
    Ok(Some((kind, unlock(&cipher.to_ascii_lowercase(), &iv, passphrase, &body)?)))
}

fn unlock(cipher: &str, iv: &[u8], passphrase: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    // OpenSSL's way from a passphrase to a key: MD5 over the block before, the passphrase and the salt.
    let key = |length: usize| {
        let mut key: Vec<u8> = Vec::new();
        let mut block: Vec<u8> = Vec::new();
        while key.len() < length {
            block = Md5::new().chain_update(&block).chain_update(passphrase).chain_update(&iv[..8]).finalize().to_vec();
            key.extend_from_slice(&block);
        }
        key.truncate(length);
        key
    };
    if iv.len() != if cipher == "des-ede3-cbc" { 8 } else { 16 } {
        return Err("Malformed encrypted OpenSSH private key".into());
    }
    macro_rules! decrypt {
        ($cipher:ty, $length:expr) => {
            cbc::Decryptor::<$cipher>::new_from_slices(&key($length), iv)
                .map_err(|_| BAD_PASSPHRASE)?
                .decrypt_padded_vec::<Pkcs7>(body)
                .map_err(|_| BAD_PASSPHRASE.to_string())
        };
    }
    match cipher {
        "aes-128-cbc" => decrypt!(aes::Aes128, 16),
        "aes-192-cbc" => decrypt!(aes::Aes192, 24),
        "aes-256-cbc" => decrypt!(aes::Aes256, 32),
        "des-ede3-cbc" => decrypt!(des::TdesEde3, 24),
        _ => Err(format!("Cipher ({cipher}) not supported for encrypted OpenSSH private key. Convert the key with `ssh-keygen -p -f <file>`")),
    }
}

/// The public half of a private key, as it stands in `authorized_keys`.
pub fn public_key_of(pem: &str, passphrase: Option<&str>) -> Result<String, String> {
    private_key(pem, passphrase)?.public_key().to_openssh().map_err(|e| e.to_string())
}
