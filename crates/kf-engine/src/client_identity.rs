//! The certificate with which we prove to a server who we are (mutual TLS), from PEM files as OpenSSL writes them.

use std::sync::Arc;

use pkcs8::EncryptedPrivateKeyInfoRef;
use rustls::pki_types::pem::{PemObject as _, SectionKind};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::connectors::groups::g17::sftp::old_keys;

/// Cheap to clone. Its `Debug` says nothing about the key.
#[derive(Clone)]
pub struct ClientIdentity(Arc<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>);

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientIdentity")
    }
}

impl ClientIdentity {
    /// The errors say what is wrong and never show a part of the key.
    pub fn from_pem(certificates: &str, key: &str, passphrase: Option<&str>) -> Result<Self, String> {
        let certificates = CertificateDer::pem_slice_iter(certificates.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .ok()
            .filter(|found| !found.is_empty())
            .ok_or("The certificate could not be read: paste the whole PEM file, with its BEGIN and END lines")?;
        let key = private_key(key.trim(), passphrase.filter(|passphrase| !passphrase.is_empty()))?;
        let identity = Self(Arc::new((certificates, key)));
        identity.add_to(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(rustls::RootCertStore::empty()))?;
        Ok(identity)
    }

    pub(crate) fn add_to(&self, builder: rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>) -> Result<rustls::ClientConfig, String> {
        let (certificates, key) = &*self.0;
        builder.with_client_auth_cert(certificates.clone(), key.clone_key()).map_err(|e| match e {
            rustls::Error::InconsistentKeys(_) => "The private key does not belong to the certificate".to_string(),
            _ => "The certificate or the private key is of a kind that is not supported".to_string(),
        })
    }
}

fn private_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKeyDer<'static>, String> {
    const UNREADABLE: &str = "The private key could not be read: paste the whole PEM file, with its BEGIN and END lines";
    const WRONG_PASSPHRASE: &str = "The private key could not be opened: check its passphrase";
    if pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        let (_, der) = pkcs8::der::pem::decode_vec(pem.as_bytes()).map_err(|_| UNREADABLE)?;
        let locked = EncryptedPrivateKeyInfoRef::try_from(der.as_slice()).map_err(|_| UNREADABLE)?;
        let open = locked.decrypt(passphrase.unwrap_or("")).map_err(|_| WRONG_PASSPHRASE)?;
        return Ok(PrivatePkcs8KeyDer::from(open.as_bytes().to_vec()).into());
    }
    if let Some((kind, der)) = old_keys::unlocked_der(pem, passphrase).map_err(|_| WRONG_PASSPHRASE)? {
        let kind = if kind == "EC" { SectionKind::EcPrivateKey } else { SectionKind::RsaPrivateKey };
        return PrivateKeyDer::from_pem(kind, der).ok_or_else(|| UNREADABLE.to_string());
    }
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| UNREADABLE.to_string())
}
