//! HMAC proofs and web login tokens.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hive_proto::ids::Nonce;
use hive_proto::invite::{enroll_proof_message, web_login_token_input, web_proof_message};
use hive_proto::keys::{EncPublicKey, PublicKey};
use hmac::{KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::verify::sha256_hex;

type HmacSha256 = hmac::Hmac<Sha256>;

fn mac(key: &[u8]) -> HmacSha256 {
    <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length")
}

/// base64url HMAC-SHA256.
pub fn hmac_b64(key: &[u8], msg: &[u8]) -> String {
    let mut m = mac(key);
    m.update(msg);
    URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
}

/// Constant-time check of a base64url HMAC-SHA256.
pub fn hmac_check(key: &[u8], msg: &[u8], proof_b64: &str) -> bool {
    let Ok(tag) = URL_SAFE_NO_PAD.decode(proof_b64) else {
        return false;
    };
    let mut m = mac(key);
    m.update(msg);
    m.verify_slice(&tag).is_ok()
}

fn decode_secret(secret_b64: &str) -> Option<Zeroizing<Vec<u8>>> {
    URL_SAFE_NO_PAD
        .decode(secret_b64.trim())
        .ok()
        .map(Zeroizing::new)
}

/// Proof a new device sends when redeeming an invite (see `hive_proto::invite`).
pub fn enroll_proof(
    secret_b64: &str,
    invite_id: &Nonce,
    pubkey: &PublicKey,
    enc: &EncPublicKey,
) -> Option<String> {
    let key = decode_secret(secret_b64)?;
    Some(hmac_b64(
        &key,
        &enroll_proof_message(invite_id, pubkey, enc),
    ))
}

pub fn check_enroll_proof(
    secret_b64: &str,
    invite_id: &Nonce,
    pubkey: &PublicKey,
    enc: &EncPublicKey,
    proof: &str,
) -> bool {
    decode_secret(secret_b64)
        .is_some_and(|key| hmac_check(&key, &enroll_proof_message(invite_id, pubkey, enc), proof))
}

/// A fresh 64-character web key (hex of 32 random bytes). Shown once.
pub fn new_web_key64() -> Zeroizing<String> {
    Zeroizing::new(crate::rand::random_hex(64))
}

/// `login_token = hex(SHA-256("hive/web-login/v1" ‖ 0 ‖ key64))` — what the browser sends.
pub fn web_login_token(key64: &str) -> String {
    sha256_hex(&web_login_token_input(key64.trim()))
}

/// `login_hash = hex(SHA-256(login_token as ASCII))` — what the desk stores.
pub fn web_login_hash(login_token_hex: &str) -> String {
    sha256_hex(login_token_hex.trim().to_ascii_lowercase().as_bytes())
}

/// The id of a web invite is derived from its 64-character key, so a browser that only
/// knows the key can compute the id its proof must cover:
/// `Nonce(first 16 bytes of SHA-256("hive/web-invite-id/v1" ‖ 0 ‖ key64))`.
/// The id reveals nothing about the key.
pub fn web_invite_id(key64: &str) -> Nonce {
    use sha2::Digest;
    let mut input = b"hive/web-invite-id/v1\0".to_vec();
    input.extend_from_slice(key64.trim().as_bytes());
    let d = Sha256::digest(&input);
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    Nonce::from_bytes(b)
}

/// Browser proof for its issuing A (the desk cannot compute this: it never sees key64).
pub fn web_proof(key64: &str, invite_id: &Nonce, pubkey: &PublicKey) -> String {
    hmac_b64(
        key64.trim().as_bytes(),
        &web_proof_message(invite_id, pubkey),
    )
}

pub fn check_web_proof(key64: &str, invite_id: &Nonce, pubkey: &PublicKey, proof: &str) -> bool {
    hmac_check(
        key64.trim().as_bytes(),
        &web_proof_message(invite_id, pubkey),
        proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::{new_nonce, random_secret_b64};

    #[test]
    fn enroll_proofs() {
        let secret = random_secret_b64();
        let id = new_nonce();
        let pk = PublicKey::Ed25519([1; 32]);
        let enc = EncPublicKey([2; 32]);
        let p = enroll_proof(&secret, &id, &pk, &enc).unwrap();
        assert!(check_enroll_proof(&secret, &id, &pk, &enc, &p));
        assert!(!check_enroll_proof(
            &secret,
            &id,
            &PublicKey::Ed25519([3; 32]),
            &enc,
            &p
        ));
        assert!(!check_enroll_proof(
            &random_secret_b64(),
            &id,
            &pk,
            &enc,
            &p
        ));
        assert!(!check_enroll_proof(&secret, &id, &pk, &enc, "not-base64!"));
    }

    #[test]
    fn web_tokens() {
        let key = new_web_key64();
        assert_eq!(key.len(), 64);
        let token = web_login_token(&key);
        let hash = web_login_hash(&token);
        assert_eq!(web_login_hash(&token.to_uppercase()), hash);
        assert_ne!(token, hash);
        let id = new_nonce();
        let pk = PublicKey::Ed25519([4; 32]);
        let proof = web_proof(&key, &id, &pk);
        assert!(check_web_proof(&key, &id, &pk, &proof));
        // knowing only the token (what the desk sees) does not help
        assert!(!check_web_proof(&token, &id, &pk, &proof));
        // the invite id is derivable from the key alone, and stable
        assert_eq!(
            web_invite_id(&key),
            web_invite_id(&format!(" {} ", key.as_str()))
        );
        assert_ne!(web_invite_id(&key), web_invite_id(&new_web_key64()));
    }
}
