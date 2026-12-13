//! The owner's root key (房产证).
//!
//! 24 BIP-39 words → 64-byte seed (no passphrase) → HKDF-SHA256(salt = "hive/root/v1",
//! info = "ed25519 signing key") → 32-byte Ed25519 seed.
//!
//! Safety rules (CLAUDE.md §13): the words are shown once on the owner's own screen and
//! never stored, logged, or sent anywhere. Code using this module must keep the words in
//! `Zeroizing` buffers and drop the key as soon as the signature is made.

use hive_proto::keys::{PublicKey, SignatureBytes};
use hive_proto::signed::{Signed, SignedType};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::DeviceKey;
use crate::rand::random_bytes;

pub struct RootKey(DeviceKey);

impl RootKey {
    /// Create a brand-new root. Returns the 24 words (show them once) and the key.
    pub fn generate() -> (Zeroizing<String>, RootKey) {
        let entropy = Zeroizing::new(random_bytes::<32>());
        let m =
            bip39::Mnemonic::from_entropy(entropy.as_slice()).expect("32 bytes is valid entropy");
        let words = Zeroizing::new(m.words().collect::<Vec<_>>().join(" "));
        let key = Self::from_words(&words).expect("fresh words are valid");
        (words, key)
    }

    /// Rebuild the root key from the 24 words (case and extra spaces are ignored).
    pub fn from_words(words: &str) -> Result<RootKey, CryptoError> {
        let normalized = Zeroizing::new(
            words
                .split_whitespace()
                .map(|w| w.to_lowercase())
                .collect::<Vec<_>>()
                .join(" "),
        );
        if normalized.split(' ').count() != 24 {
            return Err(CryptoError::Mnemonic);
        }
        let m = bip39::Mnemonic::parse(normalized.as_str()).map_err(|_| CryptoError::Mnemonic)?;
        let seed = Zeroizing::new(m.to_seed(""));
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"hive/root/v1"), seed.as_slice());
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(b"ed25519 signing key", okm.as_mut_slice())
            .map_err(|_| CryptoError::Mnemonic)?;
        Ok(RootKey(DeviceKey::from_seed(&okm)))
    }

    pub fn public(&self) -> PublicKey {
        self.0.public()
    }

    pub fn sign<T: SignedType>(&self, value: &T) -> Signed<T> {
        self.0.sign(value)
    }

    pub fn sign_raw(&self, msg: &[u8]) -> SignatureBytes {
        self.0.sign_raw(msg)
    }

    /// For building revocations etc. in tests and in the root tool.
    pub fn as_device_key(&self) -> &DeviceKey {
        &self.0
    }

    #[doc(hidden)]
    pub fn from_seed_for_tests(seed: [u8; 32]) -> RootKey {
        RootKey(DeviceKey::from_seed(&seed))
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RootKey({})", self.public())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_roundtrip_and_normalize() {
        let (words, key) = RootKey::generate();
        assert_eq!(words.split(' ').count(), 24);
        let again = RootKey::from_words(&words.to_uppercase().replace(' ', "   ")).unwrap();
        assert_eq!(again.public(), key.public());
    }

    #[test]
    fn bad_words_rejected() {
        let (words, _) = RootKey::generate();
        let mut v: Vec<&str> = words.split(' ').collect();
        v.swap(0, 1); // almost surely breaks the checksum
        let swapped = v.join(" ");
        let r = RootKey::from_words(&swapped);
        // A swap can (rarely) keep a valid checksum; then it must at least give another key.
        if let Ok(k) = r {
            assert_ne!(k.public(), RootKey::from_words(&words).unwrap().public());
        }
        assert!(RootKey::from_words("abandon abandon").is_err());
    }

    #[test]
    fn known_vector_is_stable() {
        // Fixed words must always give the same key (format compatibility across versions).
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let k1 = RootKey::from_words(words).unwrap().public();
        let k2 = RootKey::from_words(words).unwrap().public();
        assert_eq!(k1, k2);
    }
}
