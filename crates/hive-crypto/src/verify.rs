//! Signature verification.

use hive_proto::keys::{PublicKey, SignatureBytes};
use hive_proto::signed::{Signed, SignedType};
use sha2::{Digest, Sha256};

use crate::error::CryptoError;

/// Verify a raw signature.
///
/// - Ed25519 uses `verify_strict` (rejects malleable/small-order cases).
/// - P-256 is ECDSA with SHA-256 over `msg`, signature in `r || s` form (WebCrypto).
pub fn verify_raw(pk: &PublicKey, msg: &[u8], sig: &SignatureBytes) -> Result<(), CryptoError> {
    match pk {
        PublicKey::Ed25519(bytes) => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                .map_err(|_| CryptoError::BadSignature)?;
            let s = ed25519_dalek::Signature::from_slice(&sig.0)
                .map_err(|_| CryptoError::BadSignature)?;
            vk.verify_strict(msg, &s)
                .map_err(|_| CryptoError::BadSignature)
        }
        PublicKey::P256(sec1) => {
            use p256::ecdsa::signature::Verifier;
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
                .map_err(|_| CryptoError::BadSignature)?;
            let s = p256::ecdsa::Signature::from_slice(&sig.0)
                .map_err(|_| CryptoError::BadSignature)?;
            // WebCrypto may emit high-S signatures; accept them in normalized form.
            let s = s.normalize_s();
            vk.verify(msg, &s).map_err(|_| CryptoError::BadSignature)
        }
    }
}

/// Check `s` with the key it names and return the decoded payload.
///
/// This only proves "whoever holds `s.signer` signed this". Callers must still check that
/// `s.signer` is the key they expect (use [`verify_by`]) or that it is backed by a badge.
pub fn verify<T: SignedType>(s: &Signed<T>) -> Result<T, CryptoError> {
    verify_raw(&s.signer, &s.signing_input()?, &s.sig)?;
    Ok(s.decode_unverified()?)
}

/// Check that `s` was signed by exactly `expected` and return the payload.
pub fn verify_by<T: SignedType>(s: &Signed<T>, expected: &PublicKey) -> Result<T, CryptoError> {
    if &s.signer != expected {
        return Err(CryptoError::BadSignature);
    }
    verify(s)
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Short, human-comparable fingerprint of a key, e.g. `7f3a-9c21-04be-11d2`.
pub fn fingerprint(pk: &PublicKey) -> String {
    let d = Sha256::digest(pk.to_canonical().as_bytes());
    let h = hex::encode(&d[..8]);
    format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;

    #[test]
    fn p256_browser_style_signature() {
        // Simulate a WebCrypto ECDSA P-256 key signing a message.
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = sk.verifying_key();
        let sec1 = vk.to_sec1_point(false);
        let pk = PublicKey::P256(sec1.as_bytes().to_vec());
        let msg = b"hive/web-login/v1\0nonce";
        let sig: p256::ecdsa::Signature = sk.sign(msg);
        let sb = SignatureBytes(sig.to_bytes().to_vec());
        assert!(verify_raw(&pk, msg, &sb).is_ok());
        assert!(verify_raw(&pk, b"other", &sb).is_err());
    }

    #[test]
    fn fingerprint_shape() {
        let fp = fingerprint(&PublicKey::Ed25519([1; 32]));
        assert_eq!(fp.len(), 19);
        assert_eq!(fp.matches('-').count(), 3);
    }
}
