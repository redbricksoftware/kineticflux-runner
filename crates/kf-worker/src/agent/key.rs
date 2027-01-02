//! The key of an On-Prem Agent: with it the agent signs what it asks the cloud for, and opens what the cloud sealed for it.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use ring::{aead, agreement, digest, hmac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).expect("the system gives random numbers");
    bytes
}

/// Ed25519, both halves as 32 raw bytes in base64url.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentKey {
    pub public_key: String,
    pub private_key: String,
}

impl AgentKey {
    pub fn create() -> Self {
        let seed: [u8; 32] = random();
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("32 bytes are a key");
        Self { public_key: b64(pair.public_key()), private_key: b64(seed) }
    }

    fn pair(&self) -> Option<Ed25519KeyPair> {
        let [public, private] = [&self.public_key, &self.private_key].map(|half| URL_SAFE_NO_PAD.decode(half));
        Ed25519KeyPair::from_seed_and_public_key(&private.ok()?, &public.ok()?).ok()
    }

    /// Whether the halves belong together.
    pub fn is_usable(&self) -> bool {
        self.pair().is_some()
    }

    /// Of a key that `is_usable`.
    pub fn sign(&self, text: &str) -> String {
        b64(self.pair().expect("the key was checked when it was read").sign(text.as_bytes()))
    }

    /// As the web app shows it, for a person to compare.
    pub fn fingerprint(&self) -> String {
        let public = URL_SAFE_NO_PAD.decode(&self.public_key).unwrap_or_default();
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest::digest(&digest::SHA256, &public)))
    }
}

/// What the agent signs to enrol a key, so that nobody enrols one that is not theirs.
pub fn enrolment_text(agent_id: &str, code: &str, public_key: &str) -> String {
    ["kf-agent-enrol-v1", agent_id, code, public_key].join("\n")
}

/// Who signs.
pub struct Signer {
    pub agent_id: String,
    pub key: AgentKey,
}

/// The proof for one request, and what opens the reply to it and to no other.
pub struct SignedRequest {
    pub proof: Value,
    reply_key: agreement::EphemeralPrivateKey,
    context: String,
}

impl Signer {
    /// With a connection: for its credentials. Without one: for the secrets of the run.
    pub fn sign(&self, flow_run_id: &str, attempt: u64, connector_instance_id: Option<&str>) -> SignedRequest {
        let reply_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new()).expect("a key for the reply");
        let public = b64(reply_key.compute_public_key().expect("the public half"));
        let nonce = b64(random::<16>());
        let path = format!("/agent/runs/{flow_run_id}/{}", if connector_instance_id.is_some() { "resolve-credentials" } else { "secrets" });
        let (attempt_text, connection) = (attempt.to_string(), connector_instance_id.unwrap_or_default());
        let text = ["kf-agent-request-v1", "POST", &path, &self.agent_id, &attempt_text, &nonce, &public, connection].join("\n");
        SignedRequest {
            context: ["kf-agent-reply-v1", &path, &self.agent_id, &attempt_text, &nonce, connection].join("\n"),
            proof: json!({ "attempt": attempt, "nonce": nonce, "replyKey": public, "signature": self.key.sign(&text) }),
            reply_key,
        }
    }
}

impl SignedRequest {
    /// The error does not say why: the reason could quote what was sealed.
    pub fn open(self, sealed: &Value) -> Result<Value, &'static str> {
        let part = |name: &str| sealed.get(name)?.as_str().and_then(|text| URL_SAFE_NO_PAD.decode(text).ok());
        let opened = || -> Option<Value> {
            let (enc, ciphertext) = (part("enc")?, part("ciphertext")?);
            let own = self.reply_key.compute_public_key().ok()?;
            let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &enc);
            let plain = agreement::agree_ephemeral(self.reply_key, &peer, |shared| open_sealed(shared, &enc, own.as_ref(), self.context.as_bytes(), ciphertext)).ok()??;
            serde_json::from_slice(&plain).ok()
        };
        opened().ok_or("The encrypted reply of the cloud could not be opened")
    }
}

/// HPKE (RFC 9180) in base mode, for one message: X25519 and HKDF-SHA256 for the key, AES-128-GCM for the text.
/// `shared` is what the two X25519 keys have in common.
fn open_sealed(shared: &[u8], enc: &[u8], own_public: &[u8], info: &[u8], mut ciphertext: Vec<u8>) -> Option<Vec<u8>> {
    const KEM: &[u8] = b"KEM\x00\x20";
    const HPKE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x01";
    let mac = |key: &[u8], parts: &[&[u8]]| {
        let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
        parts.iter().for_each(|part| mac.update(part));
        mac.sign()
    };
    let extract = |suite: &[u8], salt: &[u8], label: &[u8], input: &[u8]| mac(salt, &[b"HPKE-v1", suite, label, input]);
    // One block of HKDF is enough for everything here.
    let expand = |suite: &[u8], key: &[u8], label: &[u8], info: &[u8], length: u8| {
        mac(key, &[&[0, length], b"HPKE-v1", suite, label, info, &[1]]).as_ref()[..length.into()].to_vec()
    };

    let secret = extract(KEM, b"", b"eae_prk", shared);
    let secret = expand(KEM, secret.as_ref(), b"shared_secret", &[enc, own_public].concat(), 32);
    let (no_psk, info) = (extract(HPKE, b"", b"psk_id_hash", b""), extract(HPKE, b"", b"info_hash", info));
    let context = [&[0], no_psk.as_ref(), info.as_ref()].concat();
    let secret = extract(HPKE, &secret, b"secret", b"");
    let key = expand(HPKE, secret.as_ref(), b"key", &context, 16);
    let nonce = expand(HPKE, secret.as_ref(), b"base_nonce", &context, 12);

    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key).ok()?);
    let nonce = aead::Nonce::try_assume_unique_for_key(&nonce).ok()?;
    let length = key.open_in_place(nonce, aead::Aad::empty(), &mut ciphertext).ok()?.len();
    ciphertext.truncate(length);
    Some(ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made by the service with fixed keys (`agentReplyVector.json`). `SHARED` is what X25519 gives for them.
    #[test]
    fn opens_what_the_service_has_sealed() {
        const SHARED: &str = "rpl4PeG-ZzguZC-u7HGF0bXQPo9b_gSrdRjodfm9-mY";
        const OWN: &str = "QYUjIP82dJX6UiyUy4OvOR5OiQGDknJbvyCY3ZMbxCQ";
        const ENC: &str = "YIC75RAF6prMhjWAzlcxfUa-9jM1WNW_qX5GE0KYUAU";
        const SEALED: &str = "qUuk6KUwmzy1ehsINkshTVOzYhXaFIG6_L4JAfi0VshfAVIa_B6-rXTNy1pLRTTcijZcW6vCknYsI-P_-3eh8dtW-HHwpyFjexjOKby_38d8Zd0XCnvxXNNH";
        const CONTEXT: &str = "kf-agent-reply-v1\n/agent/runs/0197f1de-0000-7000-8000-00000000000a/secrets\n0197f1de-0000-7000-8000-00000000000b\n2\nAAECAwQFBgcICQoLDA0ODw\n";
        let raw = |text: &str| URL_SAFE_NO_PAD.decode(text).unwrap();
        let open = |context: &str, sealed: Vec<u8>| open_sealed(&raw(SHARED), &raw(ENC), &raw(OWN), context.as_bytes(), sealed);
        let plain = open(CONTEXT, raw(SEALED)).expect("it is ours");
        assert_eq!(String::from_utf8(plain).unwrap(), "{\"secrets\":{\"0197f1de-0000-7000-8000-00000000000c\":\"not a secret ä🔑\"}}");
        assert_eq!(open("another run", raw(SEALED)), None);
        assert_eq!(open(CONTEXT, raw(SEALED)[1..].to_vec()), None);
        assert_eq!(open(CONTEXT, Vec::new()), None);
    }

    #[test]
    fn a_reply_that_is_no_reply_is_refused() {
        let signer = Signer { agent_id: "agent".to_string(), key: AgentKey::create() };
        for sealed in [json!(null), json!([]), json!({}), json!({ "enc": 1, "ciphertext": 2 }), json!({ "enc": "", "ciphertext": "" }), json!({ "enc": b64([0; 32]), "ciphertext": b64([1; 40]) })] {
            assert!(signer.sign("run", 1, None).open(&sealed).is_err(), "{sealed}");
        }
    }

    #[test]
    fn halves_of_two_keys_are_no_key() {
        let (one, other) = (AgentKey::create(), AgentKey::create());
        assert!(one.is_usable());
        assert!(!AgentKey { public_key: other.public_key, ..one.clone() }.is_usable());
        assert!(!AgentKey { private_key: "x".to_string(), ..one }.is_usable());
    }
}
