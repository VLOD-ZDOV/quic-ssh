//! `revoked_keys`: keys and certificates that may not log in, like sshd's
//! `RevokedKeys`. The file is either a list of public keys (one per line) or
//! a binary KRL made with `ssh-keygen -k` (keys, SHA1/SHA256 fingerprints,
//! certificate serials and key IDs per CA).

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::path::Path;

use anyhow::{bail, Context, Result};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use ssh_key::public::KeyData;

use crate::authkeys::Offered;

const KRL_MAGIC: &[u8; 8] = b"SSHKRL\n\0";

/// Certificates revoked for one CA (`None` = any CA).
#[derive(Debug, Default)]
struct CertRevocations {
    ca: Option<Vec<u8>>,
    serials: Vec<RangeInclusive<u64>>,
    key_ids: HashSet<String>,
}

#[derive(Debug, Default)]
pub struct Revoked {
    /// Key blobs (SSH wire format).
    keys: HashSet<Vec<u8>>,
    sha1: HashSet<Vec<u8>>,
    sha256: HashSet<Vec<u8>>,
    certs: Vec<CertRevocations>,
}

/// The revocation list for this login.
pub enum Revocation {
    /// No `revoked_keys` configured.
    None,
    List(std::sync::Arc<Revoked>),
    /// Configured but unreadable or damaged: no key is accepted (as in sshd).
    Broken,
}

impl Revocation {
    /// Reads the list, or reuses the one parsed before if the file has not
    /// changed (it is checked at every login, also for unknown users).
    pub fn load(path: Option<&Path>) -> Revocation {
        use std::sync::{Arc, Mutex};
        use std::io::Read;
        // A timestamp cannot identify file contents. Match the digest of
        // exactly the same snapshot we parse, including after atomic swaps.
        type Cached = Option<([u8; 32], Arc<Revoked>)>;
        static CACHE: Mutex<Cached> = Mutex::new(None);
        let Some(path) = path else { return Revocation::None };
        let load = || -> Result<Arc<Revoked>> {
            let mut data = Vec::new();
            crate::platform::trusted_file(path)?.read_to_end(&mut data)?;
            let stamp: [u8; 32] = Sha256::digest(&data).into();
            if let Some((cached, list)) = CACHE.lock().unwrap().as_ref() {
                if stamp == *cached {
                    return Ok(list.clone());
                }
            }
            let list = Arc::new(Revoked::parse(&data)?);
            *CACHE.lock().unwrap() = Some((stamp, list.clone()));
            Ok(list)
        };
        match load() {
            Ok(list) => {
                Revocation::List(list)
            }
            Err(e) => {
                tracing::error!("revoked_keys {}: {e:#}; refusing all keys", path.display());
                Revocation::Broken
            }
        }
    }

    /// Why `offered` may not be used, if it may not.
    pub fn check(&self, offered: &Offered) -> Result<(), String> {
        match self {
            Revocation::None => Ok(()),
            Revocation::Broken => Err("the server's revoked keys list is unreadable".into()),
            Revocation::List(list) if list.revoked(offered) => Err("key is revoked".into()),
            Revocation::List(_) => Ok(()),
        }
    }
}

fn blob(key: &KeyData) -> Vec<u8> {
    ssh_key::PublicKey::from(key.clone()).to_bytes().unwrap_or_default()
}

impl Revoked {
    pub fn parse(data: &[u8]) -> Result<Revoked> {
        if data.starts_with(KRL_MAGIC) {
            return parse_krl(data).context("bad KRL");
        }
        let text = std::str::from_utf8(data).context("neither a KRL nor a text file")?;
        let mut out = Revoked::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // A certificate line (`id-cert.pub`) revokes the key in it, as in sshd.
            let key = if let Ok(cert) = crate::keys::Cert::from_openssh(line) {
                cert.public_key().clone()
            } else {
                let key = ssh_key::PublicKey::from_openssh(line)
                    .with_context(|| format!("line {}: not a public key", n + 1))?;
                if key.key_data().is_certificate() {
                    bail!("line {}: malformed certificate", n + 1);
                }
                key.key_data().clone()
            };
            out.keys.insert(blob(&key));
        }
        Ok(out)
    }

    fn key_revoked(&self, key: &KeyData) -> bool {
        let b = blob(key);
        self.keys.contains(&b) || self.sha1.contains(Sha1::digest(&b).as_slice()) || self.sha256.contains(Sha256::digest(&b).as_slice())
    }

    pub fn revoked(&self, offered: &Offered) -> bool {
        match offered {
            Offered::Key(k) => self.key_revoked(k),
            Offered::Cert(cert) => {
                // The certified key and the CA can be revoked as plain keys too.
                if self.key_revoked(cert.public_key()) || self.key_revoked(cert.signature_key()) {
                    return true;
                }
                let ca = blob(cert.signature_key());
                self.certs.iter().filter(|c| c.ca.as_ref().is_none_or(|k| *k == ca)).any(|c| {
                    c.serials.iter().any(|r| r.contains(&cert.serial())) || c.key_ids.contains(cert.key_id())
                })
            }
        }
    }
}

/// Reads SSH wire-format fields.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!("truncated");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into()?))
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// Serials past this many bits of a bitmap are not expanded.
const MAX_BITMAP_BITS: usize = 1 << 24;

fn parse_krl(data: &[u8]) -> Result<Revoked> {
    let mut r = Reader(&data[KRL_MAGIC.len()..]);
    let format = r.u32()?;
    if format != 1 {
        bail!("unsupported KRL format version {format}");
    }
    let _krl_version = r.u64()?;
    let _generated = r.u64()?;
    let _flags = r.u64()?;
    let _reserved = r.string()?;
    let _comment = r.string()?;
    let mut out = Revoked::default();
    let mut signed = false;
    while !r.done() {
        let kind = r.u8()?;
        let mut s = Reader(r.string()?);
        // Signatures come last (as in OpenSSH's krl.c).
        if signed && kind != 4 {
            bail!("KRL section {kind} after a signature");
        }
        match kind {
            // Certificates.
            1 => {
                let ca = s.string()?;
                let _reserved = s.string()?;
                let mut certs = CertRevocations { ca: (!ca.is_empty()).then(|| ca.to_vec()), ..Default::default() };
                while !s.done() {
                    let sub = s.u8()?;
                    let mut d = Reader(s.string()?);
                    match sub {
                        0x20 => {
                            while !d.done() {
                                let n = d.u64()?;
                                certs.serials.push(n..=n);
                            }
                        }
                        0x21 => {
                            if d.done() {
                                bail!("empty serial range section");
                            }
                            while !d.done() {
                                let (lo, hi) = (d.u64()?, d.u64()?);
                                if lo > hi {
                                    bail!("inverted serial range {lo}..={hi}");
                                }
                                certs.serials.push(lo..=hi);
                            }
                        }
                        0x22 => {
                            let offset = d.u64()?;
                            // An mpint: big-endian, bit 0 is the last byte's lowest bit.
                            let bits = d.string()?;
                            if !d.done() {
                                bail!("trailing data in serial bitmap section");
                            }
                            if bits.len().saturating_mul(8) > MAX_BITMAP_BITS {
                                bail!("serial bitmap too large");
                            }
                            // Runs of set bits become one range each.
                            let mut run: Option<RangeInclusive<u64>> = None;
                            for (i, byte) in bits.iter().rev().enumerate() {
                                for bit in 0..8 {
                                    let set = byte & (1 << bit) != 0;
                                    if !set {
                                        certs.serials.extend(run.take());
                                        continue;
                                    }
                                    let n = offset.checked_add((i * 8 + bit) as u64).context("serial overflow")?;
                                    match run.take() {
                                        Some(r) if r.end().checked_add(1) == Some(n) => run = Some(*r.start()..=n),
                                        Some(r) => {
                                            certs.serials.push(r);
                                            run = Some(n..=n);
                                        }
                                        None => run = Some(n..=n),
                                    }
                                }
                            }
                            certs.serials.extend(run);
                        }
                        0x23 => {
                            while !d.done() {
                                certs.key_ids.insert(String::from_utf8_lossy(d.string()?).into_owned());
                            }
                        }
                        other => bail!("unknown certificate section {other:#x}"),
                    }
                }
                out.certs.push(certs);
            }
            2 => {
                while !s.done() {
                    out.keys.insert(s.string()?.to_vec());
                }
            }
            3 => {
                while !s.done() {
                    out.sha1.insert(s.string()?.to_vec());
                }
            }
            // A signature over the KRL: the signing key (read above), then the
            // signature itself as a string of its own. Not needed to apply it.
            4 => {
                r.string()?;
                signed = true;
            }
            5 => {
                while !s.done() {
                    out.sha256.insert(s.string()?.to_vec());
                }
            }
            other => bail!("unknown section {other}"),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> KeyData {
        let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes();
        KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(public))
    }

    fn string(v: &[u8]) -> Vec<u8> {
        let mut out = (v.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(v);
        out
    }

    fn section(kind: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend(string(data));
        out
    }

    #[test]
    fn same_size_replacement_refreshes_revocation_and_bad_input_denies() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path();
        let stamp = file.as_file().metadata().unwrap().modified().unwrap();
        for seed in [1, 2] {
            let line = ssh_key::PublicKey::from(key(seed)).to_openssh().unwrap();
            std::fs::write(path, line).unwrap();
            file.as_file().set_modified(stamp).unwrap();
            let current = Revocation::load(Some(path));
            assert!(current.check(&Offered::Key(key(seed))).is_err());
            assert!(current.check(&Offered::Key(key(3 - seed))).is_ok());
        }
        std::fs::write(path, "invalid").unwrap();
        assert!(matches!(Revocation::load(Some(path)), Revocation::Broken));
    }

    #[test]
    fn text_list() {
        let a = ssh_key::PublicKey::from(key(1)).to_openssh().unwrap();
        let list = Revoked::parse(format!("# revoked\n{a}\n").as_bytes()).unwrap();
        assert!(list.revoked(&Offered::Key(key(1))));
        assert!(!list.revoked(&Offered::Key(key(2))));
        assert!(Revoked::parse(b"not a key\n").is_err());
    }

    #[test]
    fn krl_sections() {
        let mut krl = KRL_MAGIC.to_vec();
        krl.extend(1u32.to_be_bytes());
        krl.extend([0u8; 24]);
        krl.extend(string(b""));
        krl.extend(string(b"test"));
        krl.extend(section(2, &string(&blob(&key(1)))));
        krl.extend(section(5, &string(&Sha256::digest(blob(&key(2))))));
        krl.extend(section(3, &string(&Sha1::digest(blob(&key(3))))));
        let mut certs = string(&blob(&key(9)));
        certs.extend(string(b""));
        certs.extend(section(0x20, &[7u64.to_be_bytes(), 100u64.to_be_bytes()].concat()));
        certs.extend(section(0x21, &[1000u64.to_be_bytes(), 2000u64.to_be_bytes(), 3000u64.to_be_bytes(), 3010u64.to_be_bytes()].concat()));
        certs.extend(section(0x22, &[50u64.to_be_bytes().to_vec(), string(&[0b0000_0101, 0])].concat()));
        // Bitmap reaching u64::MAX must not overflow on trailing zero bits or adjacent run check.
        certs.extend(section(0x22, &[(u64::MAX - 1).to_be_bytes().to_vec(), string(&[0b0000_0011])].concat()));
        certs.extend(section(0x23, &string(b"stolen laptop")));
        krl.extend(section(1, &certs));
        let list = Revoked::parse(&krl).unwrap();
        for k in 1..=3 {
            assert!(list.revoked(&Offered::Key(key(k))), "key {k}");
        }
        assert!(!list.revoked(&Offered::Key(key(4))));
        let c = &list.certs[0];
        let serial = |n: u64| c.serials.iter().any(|r| r.contains(&n));
        // Bitmap 0x0500 from offset 50: bits 8 and 10; second 0x21 range 3000..=3010; u64::MAX-1..=u64::MAX.
        for (n, revoked) in [
            (7, true),
            (100, true),
            (1500, true),
            (2001, false),
            (3005, true),
            (3011, false),
            (58, true),
            (60, true),
            (59, false),
            (50, false),
            (u64::MAX - 1, true),
            (u64::MAX, true),
        ] {
            assert_eq!(serial(n), revoked, "serial {n}");
        }
        assert!(c.key_ids.contains("stolen laptop"));
        // A signature: the signing key's section, then the signature as a string of its own.
        let mut signed = krl.clone();
        signed.extend(section(4, &blob(&key(8))));
        signed.extend(string(b"signature"));
        assert!(Revoked::parse(&signed).unwrap().revoked(&Offered::Key(key(1))));
        signed.extend(section(2, &string(&blob(&key(4)))));
        assert!(Revoked::parse(&signed).is_err(), "nothing but signatures after one");
        // Damaged files are refused (and then no key is accepted at all).
        assert!(Revoked::parse(&krl[..krl.len() - 3]).is_err());
        assert!(matches!(Revocation::load(Some(Path::new("/nonexistent/krl"))), Revocation::Broken));
    }
}
