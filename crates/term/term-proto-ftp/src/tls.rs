//! Certificate checking for FTPS. Servers are verified against the web roots; with
//! `insecureSkipVerify` (the self-signed case) the first certificate a server shows is pinned, like
//! known_hosts for ssh, and any other certificate afterwards is refused.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

/// Pinned certificates, one `host:port sha256-hex` line each. Shared by every connection of the
/// process so two connections racing on first use cannot pin two certificates.
pub struct Pins {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Pins {
    pub fn new(path: impl Into<PathBuf>) -> Pins {
        Pins {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    fn check(&self, key: &str, der: &[u8]) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let seen = hex(&Sha256::digest(der));
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("read {}: {e}", self.path.display())),
        };
        for line in text.lines() {
            if let Some((k, pinned)) = line.split_once(' ')
                && k == key
            {
                return if pinned.trim() == seen {
                    Ok(())
                } else {
                    Err(format!(
                        "the certificate of {key} changed (pinned sha256 {}, server sent {seen}); \
                         delete its line from {} to trust the new one",
                        pinned.trim(),
                        self.path.display()
                    ))
                };
            }
        }
        let write = || -> io::Result<()> {
            if let Some(dir) = self.path.parent() {
                fs::create_dir_all(dir)?;
            }
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            // A file that lost its final newline must not glue two pins together.
            if !text.is_empty() && !text.ends_with('\n') {
                f.write_all(b"\n")?;
            }
            writeln!(f, "{key} {seen}")
        };
        write().map_err(|e| {
            format!(
                "cannot record the certificate in {}: {e}",
                self.path.display()
            )
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug)]
struct PinOnFirstUse {
    key: String,
    pins: Arc<Pins>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for Pins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pins({})", self.path.display())
    }
}

impl ServerCertVerifier for PinOnFirstUse {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.pins
            .check(&self.key, end_entity.as_ref())
            .map(|()| ServerCertVerified::assertion())
            .map_err(rustls::Error::General)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `host_port` keys the pin, so one server keeps one certificate whatever data port it uses.
pub fn connector(
    skip_verify: bool,
    host_port: String,
    pins: Arc<Pins>,
) -> Result<TlsConnector, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)?;
    let cfg = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinOnFirstUse {
                key: host_port,
                pins,
                provider,
            }))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_use_pins_and_a_changed_certificate_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let pins = Pins::new(dir.path().join("sub").join("pins"));
        pins.check("a:21", b"cert-one").unwrap();
        pins.check("a:21", b"cert-one").unwrap();
        pins.check("b:21", b"cert-two").unwrap();
        let err = pins.check("a:21", b"cert-other").unwrap_err();
        assert!(err.contains("a:21 changed"), "{err}");
        assert!(err.contains("delete its line"), "{err}");
        pins.check("b:21", b"cert-two").unwrap();
        let text = fs::read_to_string(dir.path().join("sub").join("pins")).unwrap();
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn a_pin_file_without_final_newline_stays_parseable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins");
        fs::write(&path, "x:1 00").unwrap();
        let pins = Pins::new(&path);
        pins.check("y:2", b"c").unwrap();
        assert!(pins.check("x:1", b"c").is_err());
        pins.check("y:2", b"c").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
    }
}
