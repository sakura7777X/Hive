//! `Signed<T>`: a JSON payload plus a detached signature.
//!
//! We never re-serialize a payload to check its signature. The signer serializes `T`
//! once, signs those exact bytes, and ships them base64url-encoded in `payload`.
//! Verifiers check the signature over the shipped bytes and only then parse them.
//! This avoids every JSON canonicalization pitfall.
//!
//! Signature input (domain separated, so a badge can never be replayed as a grant):
//!
//! ```text
//! DOMAIN bytes || 0x00 || payload bytes
//! ```

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::marker::PhantomData;

use crate::ProtoError;
use crate::keys::{PublicKey, SignatureBytes};

/// A payload type that can be signed. Each type has its own domain tag.
pub trait SignedType: Serialize + DeserializeOwned {
    /// e.g. `"hive/badge/v1"`.
    const DOMAIN: &'static str;
}

/// Build the exact byte string that gets signed.
pub fn signing_input(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(domain.len() + 1 + payload.len());
    v.extend_from_slice(domain.as_bytes());
    v.push(0);
    v.extend_from_slice(payload);
    v
}

/// A signed payload. Create with `hive_crypto::sign(...)`, check with `hive_crypto::verify(...)`.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Signed<T> {
    /// base64url (no padding) of the exact UTF-8 JSON bytes that were signed.
    pub payload: String,
    /// Key that produced `sig`.
    pub signer: PublicKey,
    /// Signature over `signing_input(T::DOMAIN, payload_bytes)`.
    pub sig: SignatureBytes,
    #[serde(skip)]
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for Signed<T> {
    fn clone(&self) -> Self {
        Self {
            payload: self.payload.clone(),
            signer: self.signer.clone(),
            sig: self.sig.clone(),
            _marker: PhantomData,
        }
    }
}

impl<T> std::fmt::Debug for Signed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signed")
            .field("type", &std::any::type_name::<T>())
            .field("signer", &self.signer)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl<T> PartialEq for Signed<T> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload && self.signer == other.signer && self.sig == other.sig
    }
}

impl<T> Eq for Signed<T> {}

impl<T: SignedType> Signed<T> {
    /// Assemble from already-signed parts (used by `hive-crypto` and by browsers' signatures).
    pub fn from_parts(payload_bytes: &[u8], signer: PublicKey, sig: SignatureBytes) -> Self {
        Self {
            payload: URL_SAFE_NO_PAD.encode(payload_bytes),
            signer,
            sig,
            _marker: PhantomData,
        }
    }

    /// The raw signed bytes.
    pub fn payload_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        URL_SAFE_NO_PAD
            .decode(&self.payload)
            .map_err(|_| ProtoError::InvalidBase64)
    }

    /// The exact bytes a verifier must check the signature against.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(signing_input(T::DOMAIN, &self.payload_bytes()?))
    }

    /// Parse the payload **without** checking the signature.
    ///
    /// Only call this after `hive_crypto::verify` succeeded, or for display/debugging.
    pub fn decode_unverified(&self) -> Result<T, ProtoError> {
        let bytes = self.payload_bytes()?;
        serde_json::from_slice(&bytes).map_err(|e| ProtoError::InvalidJson(e.to_string()))
    }

    /// Re-type without touching bytes (never needed in normal code; kept private to the crate).
    #[allow(dead_code)]
    pub(crate) fn cast<U>(self) -> Signed<U> {
        Signed {
            payload: self.payload,
            signer: self.signer,
            sig: self.sig,
            _marker: PhantomData,
        }
    }
}

/// Encode any serializable value as a compact, copy-pasteable code: `<PREFIX>-<base64url(json)>`.
/// Used for invite codes and appointment requests.
pub fn encode_code<T: Serialize>(prefix: &str, value: &T) -> String {
    let json = serde_json::to_vec(value).expect("serializable");
    format!("{prefix}-{}", URL_SAFE_NO_PAD.encode(json))
}

/// Decode a code produced by [`encode_code`]. Whitespace inside the code is ignored so that
/// codes survive being wrapped by chat apps or terminals.
pub fn decode_code<T: DeserializeOwned>(prefix: &str, code: &str) -> Result<T, ProtoError> {
    let cleaned: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let body = cleaned
        .strip_prefix(prefix)
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| ProtoError::InvalidCode(format!("expected prefix {prefix}")))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| ProtoError::InvalidCode("bad base64".into()))?;
    serde_json::from_slice(&bytes).map_err(|e| ProtoError::InvalidCode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Demo {
        a: u32,
    }
    impl SignedType for Demo {
        const DOMAIN: &'static str = "hive/demo/v1";
    }

    #[test]
    fn signing_input_is_domain_separated() {
        let s = Signed::<Demo>::from_parts(
            br#"{"a":1}"#,
            PublicKey::Ed25519([0; 32]),
            SignatureBytes(vec![0; 64]),
        );
        let input = s.signing_input().unwrap();
        assert!(input.starts_with(b"hive/demo/v1\0"));
        assert_eq!(s.decode_unverified().unwrap(), Demo { a: 1 });
        let json = serde_json::to_string(&s).unwrap();
        let back: Signed<Demo> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn code_roundtrip() {
        let code = encode_code("HIVE1", &Demo { a: 42 });
        assert!(code.starts_with("HIVE1-"));
        let wrapped = format!("{}\n  {}", &code[..10], &code[10..]);
        assert_eq!(
            decode_code::<Demo>("HIVE1", &wrapped).unwrap(),
            Demo { a: 42 }
        );
        assert!(decode_code::<Demo>("OTHER", &code).is_err());
    }
}
