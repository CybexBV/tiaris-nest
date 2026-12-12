//! The LAN TLS identity of the Live listener.
//!
//! Root provisions it in `<state_dir>/tls/`: `server.pem` (leaf first, then
//! its chain), `server.key` (PEM private key) and `ca.pem` (1–8 certificates,
//! sent to seats as `ca_pem`). The Nest never makes its own: the seat client
//! trusts only the anchors built into its signed image, so the Nest is ready
//! only when its chain verifies, for its own LAN name, against a certificate in
//! `ca.pem` whose DER SHA-256 the image lists in `trust.anchors_sha256`.
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rustls::{
    RootCertStore, ServerConfig,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use sha2::{Digest, Sha256};

const MAX_PEM_BYTES: u64 = 48 * 1024;
const MAX_CA_CERTIFICATES: usize = 8;

pub struct TlsMaterial {
    pub chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    /// `ca.pem` as provisioned: what seats receive as `ca_pem`.
    pub ca_pem: String,
    ca: Vec<CertificateDer<'static>>,
    stamp: Vec<(i64, i64, u64, u64)>,
}

pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("tls")
}

fn files(dir: &Path) -> [PathBuf; 3] {
    [
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("ca.pem"),
    ]
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("Live TLS file {} is missing", display(path)))?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_PEM_BYTES,
        "Live TLS file {} is not a small regular file",
        display(path)
    );
    Ok(fs::read(path)?)
}

fn display(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn stamp(dir: &Path) -> Vec<(i64, i64, u64, u64)> {
    files(dir)
        .iter()
        .map(|path| {
            fs::symlink_metadata(path)
                .map(|m| (m.mtime(), m.ctime(), m.ino(), m.size()))
                .unwrap_or_default()
        })
        .collect()
}

impl TlsMaterial {
    pub fn load(dir: &Path) -> Result<Self> {
        let [server, key, ca] = files(dir);
        let before = stamp(dir);
        let chain = CertificateDer::pem_slice_iter(&read_bounded(&server)?)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| anyhow!("server.pem is not PEM"))?;
        ensure!(
            (1..=MAX_CA_CERTIFICATES).contains(&chain.len()),
            "server.pem must hold 1 to {MAX_CA_CERTIFICATES} certificates"
        );
        let key = PrivateKeyDer::from_pem_slice(&read_bounded(&key)?)
            .map_err(|_| anyhow!("server.key is not a PEM private key"))?;
        let ca_bytes = read_bounded(&ca)?;
        let ca_pem = String::from_utf8(ca_bytes.clone()).context("ca.pem is not text")?;
        let ca_certs = CertificateDer::pem_slice_iter(&ca_bytes)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| anyhow!("ca.pem is not PEM"))?;
        ensure!(
            (1..=MAX_CA_CERTIFICATES).contains(&ca_certs.len()),
            "ca.pem must hold 1 to {MAX_CA_CERTIFICATES} certificates"
        );
        ensure!(
            !ca_pem.contains("PRIVATE KEY"),
            "ca.pem must not contain a private key"
        );
        let material = Self {
            chain,
            key,
            ca_pem,
            ca: ca_certs,
            stamp: before.clone(),
        };
        // The key must belong to the leaf: building the config checks it.
        material.server_config()?;
        ensure!(stamp(dir) == before, "Live TLS files changed while loading");
        Ok(material)
    }

    /// Whether the files on disk are still the ones loaded.
    pub fn unchanged(&self, dir: &Path) -> bool {
        stamp(dir) == self.stamp
    }

    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .context("Live TLS protocol versions")?
                .with_no_client_auth()
                .with_single_cert(self.chain.clone(), self.key.clone_key())
                .context("server.key does not match server.pem")?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    /// DER SHA-256 of every certificate in `ca.pem`.
    pub fn ca_sha256(&self) -> Vec<String> {
        self.ca
            .iter()
            .map(|cert| hex::encode(Sha256::digest(cert.as_ref())))
            .collect()
    }

    /// Verifies the served chain for `host` as a seat of an image trusting
    /// `anchors_sha256` would: roots are only the anchors in `ca.pem`.
    pub fn verify_for(&self, anchors_sha256: &[String], host: &str) -> Result<()> {
        let mut roots = RootCertStore::empty();
        // The signed EFI client has no context yet. It must be able to
        // reach us using just the intermediates served by the listener.
        for (cert, digest) in self.ca.iter().zip(self.ca_sha256()) {
            if anchors_sha256.contains(&digest) {
                roots
                    .add(cert.clone())
                    .map_err(|_| anyhow!("a Live trust anchor in ca.pem is malformed"))?;
            }
        }
        if roots.is_empty() {
            bail!("ca.pem holds none of the trust anchors of the Live image");
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| anyhow!("Live TLS verifier"))?;
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("Live host is not a valid TLS name"))?;
        verifier
            .verify_server_cert(
                &self.chain[0],
                &self.chain[1..],
                &name,
                &[],
                UnixTime::now(),
            )
            .map_err(|error| anyhow!("the Live server certificate does not verify: {error}"))?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod testca {
    //! A tiny X.509 writer for tests: a P-256 CA and leaf certificates, so
    //! the tests exercise real chains and handshakes.
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
    };

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .iter()
                .copied()
                .skip_while(|b| *b == 0)
                .collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
        out.extend_from_slice(content);
        out
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut stack = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                stack.push(0x80 | (rest & 0x7f) as u8);
                rest >>= 7;
            }
            stack.reverse();
            body.extend(stack);
        }
        tlv(0x06, &body)
    }
    fn name(cn: &str) -> Vec<u8> {
        seq(&[tlv(0x31, &seq(&[oid("2.5.4.3"), tlv(0x0c, cn.as_bytes())]))])
    }
    fn time(t: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
        tlv(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
    fn ext(id: &str, critical: bool, value: Vec<u8>) -> Vec<u8> {
        let mut parts = vec![oid(id)];
        if critical {
            parts.push(tlv(0x01, &[0xff]));
        }
        parts.push(tlv(0x04, &value));
        seq(&parts)
    }

    pub struct Issued {
        pub der: Vec<u8>,
        pub key_pkcs8: Vec<u8>,
    }

    impl Issued {
        pub fn cert_pem(&self) -> String {
            pem("CERTIFICATE", &self.der)
        }
        pub fn key_pem(&self) -> String {
            pem("PRIVATE KEY", &self.key_pkcs8)
        }
        fn pair(&self) -> EcdsaKeyPair {
            EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &self.key_pkcs8,
                &SystemRandom::new(),
            )
            .unwrap()
        }
    }

    pub fn pem(label: &str, der: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    /// `issuer` None: self-signed CA. `host`: leaf for that IP or DNS name.
    pub fn issue(cn: &str, issuer: Option<(&Issued, &str)>, host: Option<&str>) -> Issued {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap()
            .as_ref()
            .to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng).unwrap();
        let alg = seq(&[oid("1.2.840.10045.4.3.2")]);
        let spki = seq(&[
            seq(&[oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")]),
            tlv(0x03, &[&[0_u8][..], pair.public_key().as_ref()].concat()),
        ]);
        let now = chrono::Utc::now();
        let mut serial = uuid::Uuid::new_v4().as_bytes().to_vec();
        serial[0] &= 0x7f;
        let mut extensions = Vec::new();
        match host {
            None => {
                extensions.push(ext("2.5.29.19", true, seq(&[tlv(0x01, &[0xff])])));
                extensions.push(ext("2.5.29.15", true, tlv(0x03, &[0x01, 0x06])));
            }
            Some(host) => {
                extensions.push(ext("2.5.29.19", true, seq(&[])));
                extensions.push(ext("2.5.29.15", true, tlv(0x03, &[0x07, 0x80])));
                extensions.push(ext("2.5.29.37", false, seq(&[oid("1.3.6.1.5.5.7.3.1")])));
                let general = match host.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(ip)) => tlv(0x87, &ip.octets()),
                    Ok(std::net::IpAddr::V6(ip)) => tlv(0x87, &ip.octets()),
                    Err(_) => tlv(0x82, host.as_bytes()),
                };
                extensions.push(ext("2.5.29.17", false, seq(&[general])));
            }
        }
        let issuer_cn = issuer.map_or(cn, |(_, issuer_cn)| issuer_cn);
        let tbs = seq(&[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &serial),
            alg.clone(),
            name(issuer_cn),
            seq(&[
                time(now - chrono::Duration::hours(1)),
                time(now + chrono::Duration::days(30)),
            ]),
            name(cn),
            spki,
            tlv(0xa3, &seq(&extensions)),
        ]);
        let signer = issuer.map_or(pair, |(issuer, _)| issuer.pair());
        let signature = signer.sign(&rng, &tbs).unwrap();
        let der = seq(&[
            tbs,
            alg,
            tlv(0x03, &[&[0_u8][..], signature.as_ref()].concat()),
        ]);
        Issued {
            der,
            key_pkcs8: pkcs8,
        }
    }

    /// Writes provisioned material for `host` signed by a fresh CA; returns
    /// the CA (an anchor of the image in tests).
    pub fn provision(dir: &std::path::Path, host: &str) -> Issued {
        let ca = issue("Test Live CA", None, None);
        let leaf = issue("nest", Some((&ca, "Test Live CA")), Some(host));
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("server.pem"), leaf.cert_pem()).unwrap();
        std::fs::write(dir.join("server.key"), leaf.key_pem()).unwrap();
        std::fs::write(dir.join("ca.pem"), ca.cert_pem()).unwrap();
        ca
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("live-tls-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn provisioned_chains_verify_only_against_image_anchors_and_names() {
        let dir = temp();
        let ca = testca::provision(&dir, "10.0.0.2");
        let anchor = hex::encode(Sha256::digest(&ca.der));
        let material = TlsMaterial::load(&dir).unwrap();
        assert_eq!(material.ca_sha256(), vec![anchor.clone()]);
        material.verify_for(&[anchor.clone()], "10.0.0.2").unwrap();
        assert!(material.verify_for(&["0".repeat(64)], "10.0.0.2").is_err());
        assert!(material.verify_for(&[anchor.clone()], "10.0.0.3").is_err());
        assert!(material.unchanged(&dir));

        // An intermediate CA issued by the anchor works too (release model).
        let root = testca::issue("Tiaris Live Root", None, None);
        let nest_ca = testca::issue("Nest CA", Some((&root, "Tiaris Live Root")), None);
        let leaf = testca::issue(
            "nest",
            Some((&nest_ca, "Nest CA")),
            Some("nest.school.example"),
        );
        fs::write(dir.join("server.pem"), leaf.cert_pem()).unwrap();
        fs::write(dir.join("server.key"), leaf.key_pem()).unwrap();
        fs::write(dir.join("ca.pem"), nest_ca.cert_pem() + &root.cert_pem()).unwrap();
        assert!(!material.unchanged(&dir));
        let material = TlsMaterial::load(&dir).unwrap();
        let root_anchor = hex::encode(Sha256::digest(&root.der));
        assert!(
            material
                .verify_for(std::slice::from_ref(&root_anchor), "nest.school.example")
                .is_err()
        );
        fs::write(
            dir.join("server.pem"),
            leaf.cert_pem() + &nest_ca.cert_pem(),
        )
        .unwrap();
        let material = TlsMaterial::load(&dir).unwrap();
        material
            .verify_for(&[root_anchor], "nest.school.example")
            .unwrap();
        // The Nest's own CA is not an anchor of this image.
        assert!(
            material
                .verify_for(&[anchor], "nest.school.example")
                .is_err()
        );

        // A key that does not belong to the leaf is refused at load.
        fs::write(dir.join("server.key"), root.key_pem()).unwrap();
        assert!(TlsMaterial::load(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
