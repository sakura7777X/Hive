//! Public keys and signatures as self-describing strings.
//!
//! - `ed25519:<b64url 32 bytes>` — device signing keys (agents, root, issuers)
//! - `p256:<b64url 33 or 65 bytes SEC1>` — browser keys (WebCrypto ECDSA P-256, non-extractable)
//! - `x25519:<b64url 32 bytes>` — encryption keys for end-to-end sealed files
//!
//! Signatures are base64url (no padding) of 64 raw bytes: Ed25519 signatures, or
//! ECDSA P-256 `r || s` (IEEE P1363, the format WebCrypto produces).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::ProtoError;

/// A public signing key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum PublicKey {
    Ed25519([u8; 32]),
    /// SEC1-encoded P-256 point: 33 bytes (compressed) or 65 bytes (uncompressed).
    P256(Vec<u8>),
}

impl PublicKey {
    pub fn parse(s: &str) -> Result<Self, ProtoError> {
        let (alg, b64) = s
            .split_once(':')
            .ok_or_else(|| ProtoError::InvalidKey("missing algorithm prefix".into()))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| ProtoError::InvalidKey("bad base64".into()))?;
        match alg {
            "ed25519" => {
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| ProtoError::InvalidKey("ed25519 key must be 32 bytes".into()))?;
                Ok(PublicKey::Ed25519(arr))
            }
            "p256" => {
                let ok = (bytes.len() == 33 && matches!(bytes[0], 2 | 3))
                    || (bytes.len() == 65 && bytes[0] == 4);
                if ok {
                    Ok(PublicKey::P256(bytes))
                } else {
                    Err(ProtoError::InvalidKey(
                        "p256 key must be SEC1 33/65 bytes".into(),
                    ))
                }
            }
            other => Err(ProtoError::InvalidKey(format!("unknown algorithm {other}"))),
        }
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            PublicKey::Ed25519(_) => "ed25519",
            PublicKey::P256(_) => "p256",
        }
    }

    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            PublicKey::Ed25519(b) => b,
            PublicKey::P256(b) => b,
        }
    }

    /// Canonical string form (`ed25519:…`). This exact string is what gets hashed into proofs.
    pub fn to_canonical(&self) -> String {
        format!(
            "{}:{}",
            self.algorithm(),
            URL_SAFE_NO_PAD.encode(self.raw_bytes())
        )
    }
}

impl TryFrom<String> for PublicKey {
    type Error = ProtoError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<PublicKey> for String {
    fn from(k: PublicKey) -> Self {
        k.to_canonical()
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_canonical())
    }
}

/// X25519 public key used to seal files end-to-end (`x25519:<b64url>`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EncPublicKey(pub [u8; 32]);

impl EncPublicKey {
    pub fn parse(s: &str) -> Result<Self, ProtoError> {
        let b64 = s
            .strip_prefix("x25519:")
            .ok_or_else(|| ProtoError::InvalidKey("expected x25519: prefix".into()))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| ProtoError::InvalidKey("bad base64".into()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| ProtoError::InvalidKey("x25519 key must be 32 bytes".into()))?;
        Ok(Self(arr))
    }

    pub fn to_canonical(&self) -> String {
        format!("x25519:{}", URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl TryFrom<String> for EncPublicKey {
    type Error = ProtoError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<EncPublicKey> for String {
    fn from(k: EncPublicKey) -> Self {
        k.to_canonical()
    }
}

impl fmt::Debug for EncPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncPublicKey({})", self.to_canonical())
    }
}

/// A detached signature: base64url of 64 raw bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SignatureBytes(pub Vec<u8>);

impl SignatureBytes {
    pub fn parse(s: &str) -> Result<Self, ProtoError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| ProtoError::InvalidSignature)?;
        if bytes.len() == 64 {
            Ok(Self(bytes))
        } else {
            Err(ProtoError::InvalidSignature)
        }
    }

    pub fn to_canonical(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0)
    }
}

impl TryFrom<String> for SignatureBytes {
    type Error = ProtoError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<SignatureBytes> for String {
    fn from(s: SignatureBytes) -> Self {
        s.to_canonical()
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sig({}…)", &self.to_canonical()[..12])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_roundtrip() {
        let k = PublicKey::Ed25519([9u8; 32]);
        let s = k.to_canonical();
        assert!(s.starts_with("ed25519:"));
        assert_eq!(PublicKey::parse(&s).unwrap(), k);
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(serde_json::from_str::<PublicKey>(&json).unwrap(), k);

        let mut p = vec![4u8];
        p.extend_from_slice(&[1u8; 64]);
        let pk = PublicKey::P256(p);
        assert_eq!(PublicKey::parse(&pk.to_canonical()).unwrap(), pk);

        assert!(PublicKey::parse("rsa:AAAA").is_err());
        assert!(PublicKey::parse("ed25519:AAAA").is_err());
    }

    #[test]
    fn enc_key_and_sig() {
        let e = EncPublicKey([3u8; 32]);
        assert_eq!(EncPublicKey::parse(&e.to_canonical()).unwrap(), e);
        let s = SignatureBytes(vec![5u8; 64]);
        assert_eq!(SignatureBytes::parse(&s.to_canonical()).unwrap(), s);
        assert!(SignatureBytes::parse("AAAA").is_err());
    }
}
