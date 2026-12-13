//! End-to-end sealed small files (relayed by the front desk when the road is down).
//!
//! `ephemeral X25519` + `HKDF-SHA256(shared, info = "hive/seal/v1" ‖ eph_pub ‖ recipient_pub)`
//! → XChaCha20-Poly1305 key; random 24-byte nonce; associated data = caller context
//! (e.g. the letter id), so a sealed blob cannot be replayed under another letter.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use hive_proto::files::SealedFile;
use hive_proto::keys::EncPublicKey;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::EncKey;
use crate::rand::random_bytes;
use crate::verify::sha256_hex;

fn derive_key(
    shared: &[u8; 32],
    eph: &EncPublicKey,
    recipient: &EncPublicKey,
) -> Zeroizing<[u8; 32]> {
    let mut info = b"hive/seal/v1".to_vec();
    info.extend_from_slice(&eph.0);
    info.extend_from_slice(&recipient.0);
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, shared);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut_slice())
        .expect("32 bytes is a valid HKDF length");
    okm
}

/// Seal `plaintext` so only the holder of `recipient`'s secret can open it.
pub fn seal(recipient: &EncPublicKey, plaintext: &[u8], context: &[u8]) -> SealedFile {
    let eph = EncKey::generate();
    let eph_pub = eph.public();
    let shared = Zeroizing::new(eph.diffie_hellman(recipient));
    let key = derive_key(&shared, &eph_pub, recipient);
    let cipher = XChaCha20Poly1305::new(key.as_slice().try_into().expect("32-byte key"));
    let nonce = random_bytes::<24>();
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: context,
            },
        )
        .expect("encryption with a valid key cannot fail");
    SealedFile {
        ephemeral: eph_pub.to_canonical(),
        ciphertext: URL_SAFE_NO_PAD.encode(ct),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        sha256: sha256_hex(plaintext),
    }
}

/// Open a sealed file with our secret key; checks the plaintext hash too.
pub fn open(me: &EncKey, sealed: &SealedFile, context: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let eph = EncPublicKey::parse(&sealed.ephemeral)?;
    let shared = Zeroizing::new(me.diffie_hellman(&eph));
    let key = derive_key(&shared, &eph, &me.public());
    let cipher = XChaCha20Poly1305::new(key.as_slice().try_into().expect("32-byte key"));
    let nonce: [u8; 24] = URL_SAFE_NO_PAD
        .decode(&sealed.nonce)
        .ok()
        .and_then(|n| n.try_into().ok())
        .ok_or(CryptoError::Decrypt)?;
    let ct = URL_SAFE_NO_PAD
        .decode(&sealed.ciphertext)
        .map_err(|_| CryptoError::Decrypt)?;
    let pt = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &ct,
                aad: context,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    if sha256_hex(&pt) != sealed.sha256 {
        return Err(CryptoError::Decrypt);
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open() {
        let me = EncKey::generate();
        let s = seal(&me.public(), b"hello hive", b"letter-1");
        assert_eq!(open(&me, &s, b"letter-1").unwrap(), b"hello hive");
        // wrong context
        assert!(open(&me, &s, b"letter-2").is_err());
        // wrong recipient
        assert!(open(&EncKey::generate(), &s, b"letter-1").is_err());
        // tampered
        let mut t = s.clone();
        t.ciphertext = URL_SAFE_NO_PAD.encode(b"garbage garbage garbage garbage");
        assert!(open(&me, &t, b"letter-1").is_err());
    }
}
