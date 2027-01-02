//! Which certificates of servers are trusted.
//!
//! A server in a private network often has a certificate that is its own authority: `openssl req -x509` makes it so.
//! Whoever puts it on the list of trusted authorities expects that it is accepted, and OpenSSL, and so Node, do that.
//! The checks of rustls refuse every authority that stands in for a server. Here such a certificate is accepted when
//! exactly this one is on the list; its name, its time and its purpose are checked all the same.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_name, WantsClientCert, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use x509_cert::der::oid::db::rfc5280::{ANY_EXTENDED_KEY_USAGE, ID_KP_SERVER_AUTH};
use x509_cert::der::Decode;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::Certificate;

pub struct Trust {
    roots: RootCertStore,
    /// The certificates that somebody has named, and not the usual authorities.
    named: Vec<CertificateDer<'static>>,
}

impl Trust {
    /// Nobody yet.
    pub fn none() -> Self {
        Self { roots: RootCertStore::empty(), named: Vec::new() }
    }

    /// The usual certificate authorities.
    pub fn usual() -> Self {
        Self { roots: RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }, named: Vec::new() }
    }

    pub fn add(&mut self, certificate: CertificateDer<'static>) -> Result<(), Error> {
        self.roots.add(certificate.clone())?;
        self.named.push(certificate);
        Ok(())
    }

    #[allow(deprecated)]
    pub fn into_builder(self) -> ConfigBuilder<ClientConfig, WantsClientCert> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions().expect("TLS protocol versions");
        if self.named.is_empty() {
            return builder.with_root_certificates(self.roots);
        }
        let usual = WebPkiServerVerifier::builder_with_provider(Arc::new(self.roots), provider as Arc<CryptoProvider>).build().expect("at least one certificate is trusted");
        builder.dangerous().with_custom_certificate_verifier(Arc::new(Verifier { usual, named: self.named }))
    }
}

#[derive(Debug)]
struct Verifier {
    usual: Arc<WebPkiServerVerifier>,
    named: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, server: &CertificateDer<'_>, others: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, Error> {
        match self.usual.verify_server_cert(server, others, name, ocsp, now) {
            // "An authority is used as a server" has no error of its own.
            Err(refused @ Error::InvalidCertificate(CertificateError::Other(_))) if self.named.iter().any(|named| named == server) => {
                if !is_own_authority_for_servers(server, now)? {
                    return Err(refused);
                }
                verify_server_name(&ParsedCertificate::try_from(server)?, name)?;
                Ok(ServerCertVerified::assertion())
            }
            answer => answer,
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], certificate: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.usual.verify_tls12_signature(message, certificate, signed)
    }

    fn verify_tls13_signature(&self, message: &[u8], certificate: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.usual.verify_tls13_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.usual.supported_verify_schemes()
    }
}

/// Whether nobody else stands behind this certificate, and it may be used for a server. An error when its time is wrong.
fn is_own_authority_for_servers(certificate: &CertificateDer<'_>, now: UnixTime) -> Result<bool, Error> {
    let unreadable = |_| Error::InvalidCertificate(CertificateError::BadEncoding);
    let certificate = Certificate::from_der(certificate).map_err(unreadable)?.tbs_certificate;
    let time = certificate.validity;
    if now.as_secs() < time.not_before.to_unix_duration().as_secs() {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if now.as_secs() > time.not_after.to_unix_duration().as_secs() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    let purposes = certificate.get::<ExtendedKeyUsage>().map_err(unreadable)?;
    let for_servers = purposes.is_none_or(|(_, purposes)| purposes.0.iter().any(|purpose| [ID_KP_SERVER_AUTH, ANY_EXTENDED_KEY_USAGE].contains(purpose)));
    let uses = certificate.get::<KeyUsage>().map_err(unreadable)?;
    let can_sign_in = uses.is_none_or(|(_, uses)| [KeyUsages::DigitalSignature, KeyUsages::KeyEncipherment, KeyUsages::KeyAgreement].into_iter().any(|one| uses.0.contains(one)));
    Ok(for_servers && can_sign_in && certificate.issuer == certificate.subject)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn a_certificate_that_is_its_own_authority_has_its_time_and_its_name() {
        let folder = std::env::temp_dir().join(format!("kf-tls-trust-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let config = "[req]\ndistinguished_name=n\n[n]\n[v]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=DNS:db.internal,IP:10.0.0.7\n";
        std::fs::write(folder.join("config"), config).unwrap();
        let args = "req -x509 -newkey rsa:2048 -nodes -keyout key -out pem -days 2 -subj /CN=db.internal -config config -extensions v";
        let made = std::process::Command::new("openssl").args(args.split(' ')).current_dir(&folder).output().expect("openssl");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let certificate = CertificateDer::from_pem_file(folder.join("pem")).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let usual = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
        let verifier = Verifier { usual: Arc::clone(&usual), named: vec![certificate.clone()] };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let day = Duration::from_secs(86_400);
        let check = |name: &'static str, time: Duration| verifier.verify_server_cert(&certificate, &[], &ServerName::try_from(name).unwrap(), &[], UnixTime::since_unix_epoch(time)).map(|_| ());

        // Without this module it is refused, so the checks below are ours.
        let alone = usual.verify_server_cert(&certificate, &[], &ServerName::try_from("db.internal").unwrap(), &[], UnixTime::since_unix_epoch(now));
        assert!(matches!(alone, Err(Error::InvalidCertificate(CertificateError::Other(_)))), "{alone:?}");
        assert_eq!(check("db.internal", now), Ok(()));
        assert_eq!(check("10.0.0.7", now), Ok(()));
        for other in ["db2.internal", "10.0.0.8"] {
            let answer = check(other, now);
            assert!(matches!(answer, Err(Error::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }))), "{answer:?}");
        }
        for (time, early) in [(now - day, true), (now + 3 * day, false)] {
            let answer = is_own_authority_for_servers(&certificate, UnixTime::since_unix_epoch(time));
            assert_eq!(answer, Err(Error::InvalidCertificate(if early { CertificateError::NotValidYet } else { CertificateError::Expired })));
            assert!(check("db.internal", time).is_err());
        }
    }
}
