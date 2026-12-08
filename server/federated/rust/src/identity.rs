// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

//! Ed25519 server identity and the `ed25519:<fingerprint>` id used by MHGF v3.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::protocol::CODE_ALPHABET;

pub const ID_PREFIX: &str = "ed25519:";

#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
    pub id: String,
    pub public: [u8; 32],
}

impl Identity {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self::from_signing(signing)
    }

    pub fn load(path: &str) -> std::io::Result<Self> {
        if path.is_empty() {
            return Ok(Self::generate());
        }
        let seed = match std::fs::read(path) {
            Ok(v) if v.len() == 32 => {
                let mut s = [0u8; 32];
                s.copy_from_slice(&v);
                s
            }
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{path}: an identity file must be exactly 32 bytes"),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut s = [0u8; 32];
                use rand::RngCore;
                OsRng.fill_bytes(&mut s);
                std::fs::write(path, s)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
                s
            }
            Err(e) => return Err(e),
        };
        Ok(Self::from_signing(SigningKey::from_bytes(&seed)))
    }

    fn from_signing(signing: SigningKey) -> Self {
        let public = signing.verifying_key().to_bytes();
        let id = identity_id(&public);
        Self { signing, id, public }
    }

    pub fn sign(&self, parts: &[&[u8]]) -> [u8; 64] {
        let mut msg = Vec::new();
        for p in parts {
            msg.extend_from_slice(p);
        }
        self.signing.sign(&msg).to_bytes()
    }

    pub fn verify(public: &[u8; 32], parts: &[&[u8]], sig: &[u8; 64]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(public) else {
            return false;
        };
        let mut msg = Vec::new();
        for p in parts {
            msg.extend_from_slice(p);
        }
        key.verify(&msg, &Signature::from_bytes(sig)).is_ok()
    }
}

/// Lower-case hex, as MHGF documents publish public keys.
pub fn hex_bytes(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub fn identity_id(public: &[u8; 32]) -> String {
    let digest = Sha256::digest(public);
    let mut out = String::with_capacity(ID_PREFIX.len() + 16);
    out.push_str(ID_PREFIX);
    for i in 0..16 {
        out.push(CODE_ALPHABET[(digest[i] % 32) as usize] as char);
    }
    out
}
