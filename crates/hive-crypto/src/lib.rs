//! # hive-crypto
//!
//! All cryptography in Hive goes through this crate:
//!
//! - [`keys`]   device signing keys (Ed25519) and sealing keys (X25519)
//! - [`verify`] signature checks for `Signed<T>` (Ed25519 for agents, ECDSA P-256 for browsers)
//! - [`chain`]  badge chains back to the root key, and the revocation set
//! - [`letter`] opening signed letters (replay, expiry, recipient), policy + grant checks,
//!   approvals, and building letters/replies
//! - [`issue`]  issuing badges under the issuance rules
//! - [`root`]   the owner's root key (房产证) from 24 words
//! - [`proofs`] HMAC enrollment proofs, web login tokens
//! - [`seal`]   end-to-end sealed small files (X25519 + XChaCha20-Poly1305)
//! - [`audit`]  audit hash chains
//! - [`rand`]   nonces, serials, secrets, random names
//!
//! Nothing here touches the network or the disk.

pub mod audit;
pub mod chain;
pub mod error;
pub mod issue;
pub mod keys;
pub mod letter;
pub mod proofs;
pub mod rand;
pub mod root;
pub mod seal;
pub mod verify;

pub use chain::{RevocationSet, VerifiedChain, verify_chain};
pub use error::CryptoError;
pub use keys::{DeviceKey, EncKey};
pub use letter::{
    AuthzPath, LetterBuilder, Me, OpenedLetter, ReplayCache, authorize, check_approval,
    open_letter, verify_reply,
};
pub use rand::{new_nonce, new_serial, random_bytes};
pub use root::RootKey;
pub use verify::{fingerprint, sha256_hex, verify, verify_by, verify_raw};
