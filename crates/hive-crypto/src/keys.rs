//! Device keys. The private halves never leave the device; callers persist them with
//! [`DeviceKey::to_secret_string`] into files only the agent can read.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use hive_proto::keys::{EncPublicKey, PublicKey, SignatureBytes};
use hive_proto::signed::{Signed, SignedType, signing_input};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::rand::random_bytes;

/// An Ed25519 signing key (agents, issuers). Zeroized on drop.
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    pub fn generate() -> Self {
        let seed = Zeroizing::new(random_bytes::<32>());
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    pub fn public(&self) -> PublicKey {
        PublicKey::Ed25519(self.0.verifying_key().to_bytes())
    }

    /// Sign raw bytes (used for handshakes whose message already carries a domain).
    pub fn sign_raw(&self, msg: &[u8]) -> SignatureBytes {
        SignatureBytes(self.0.sign(msg).to_bytes().to_vec())
    }

    /// Serialize `value` once, sign the exact bytes with its domain, return `Signed<T>`.
    pub fn sign<T: SignedType>(&self, value: &T) -> Signed<T> {
        let bytes = serde_json::to_vec(value).expect("signed payloads are always serializable");
        let sig = self.sign_raw(&signing_input(T::DOMAIN, &bytes));
        Signed::from_parts(&bytes, self.public(), sig)
    }

    /// The raw 32-byte seed, for building TLS key material in-process (`hive-agent::tls`).
    /// Never write it anywhere except the agent's own key file.
    pub fn expose_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// `ed25519-seed:<b64url>` — store only in a file readable by the agent.
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        let seed = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(format!("ed25519-seed:{}", URL_SAFE_NO_PAD.encode(*seed)))
    }

    pub fn from_secret_string(s: &str) -> Result<Self, CryptoError> {
        let b64 = s
            .trim()
            .strip_prefix("ed25519-seed:")
            .ok_or(CryptoError::SecretEncoding)?;
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| CryptoError::SecretEncoding)?,
        );
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SecretEncoding)?;
        let key = Self::from_seed(&seed);
        let mut seed = seed;
        zeroize::Zeroize::zeroize(&mut seed);
        Ok(key)
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKey({})", self.public())
    }
}

/// An X25519 key for opening sealed files. Zeroized on drop.
pub struct EncKey(x25519_dalek::StaticSecret);

impl EncKey {
    pub fn generate() -> Self {
        let bytes = Zeroizing::new(random_bytes::<32>());
        Self(x25519_dalek::StaticSecret::from(*bytes))
    }

    pub fn public(&self) -> EncPublicKey {
        EncPublicKey(x25519_dalek::PublicKey::from(&self.0).to_bytes())
    }

    pub(crate) fn diffie_hellman(&self, their: &EncPublicKey) -> [u8; 32] {
        let shared = self
            .0
            .diffie_hellman(&x25519_dalek::PublicKey::from(their.0));
        shared.to_bytes()
    }

    /// `x25519-secret:<b64url>` — store only in a file readable by the agent.
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        let b = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(format!("x25519-secret:{}", URL_SAFE_NO_PAD.encode(*b)))
    }

    pub fn from_secret_string(s: &str) -> Result<Self, CryptoError> {
        let b64 = s
            .trim()
            .strip_prefix("x25519-secret:")
            .ok_or(CryptoError::SecretEncoding)?;
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| CryptoError::SecretEncoding)?,
        );
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SecretEncoding)?;
        Ok(Self(x25519_dalek::StaticSecret::from(arr)))
    }
}

impl std::fmt::Debug for EncKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncKey({:?})", self.public())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Demo {
        x: u8,
    }
    impl SignedType for Demo {
        const DOMAIN: &'static str = "hive/demo/v1";
    }

    #[test]
    fn sign_verify_and_persist() {
        let k = DeviceKey::generate();
        let s = k.sign(&Demo { x: 7 });
        assert_eq!(verify(&s).unwrap(), Demo { x: 7 });

        let restored = DeviceKey::from_secret_string(&k.to_secret_string()).unwrap();
        assert_eq!(restored.public(), k.public());
        assert!(DeviceKey::from_secret_string("ed25519-seed:short").is_err());

        let e = EncKey::generate();
        let e2 = EncKey::from_secret_string(&e.to_secret_string()).unwrap();
        assert_eq!(e.public(), e2.public());
        assert!(!format!("{k:?}").contains("seed"));
    }
}
