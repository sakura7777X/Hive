use hive_proto::ProtoError;
use hive_proto::envelope::ErrorCode;
use thiserror::Error;

/// Every way a cryptographic check can fail. Messages are safe to log and show:
/// they never include key material or secrets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("bad signature")]
    BadSignature,
    #[error("bad badge chain: {0}")]
    BadChain(String),
    #[error("revoked: {0}")]
    Revoked(String),
    #[error("expired")]
    Expired,
    #[error("not yet valid (clock skew?)")]
    NotYetValid,
    #[error("letter already seen (replay)")]
    Replay,
    #[error("letter is not addressed to this recipient")]
    WrongRecipient,
    #[error("letter lifetime is too long")]
    TtlTooLong,
    #[error("sender does not match its badge")]
    SenderMismatch,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("this needs a grant from the target device")]
    NeedsGrant,
    #[error("bad grant: {0}")]
    BadGrant(String),
    #[error("bad approval: {0}")]
    BadApproval(String),
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid recovery words")]
    Mnemonic,
    #[error("invalid secret encoding")]
    SecretEncoding,
    #[error(transparent)]
    Proto(#[from] ProtoError),
}

impl CryptoError {
    /// The wire error code to send back to the caller.
    pub fn code(&self) -> ErrorCode {
        match self {
            CryptoError::BadSignature => ErrorCode::BadSignature,
            CryptoError::BadChain(_) => ErrorCode::BadChain,
            CryptoError::Revoked(_) => ErrorCode::Revoked,
            CryptoError::Expired | CryptoError::NotYetValid => ErrorCode::Expired,
            CryptoError::Replay => ErrorCode::Replay,
            CryptoError::WrongRecipient => ErrorCode::WrongRecipient,
            CryptoError::TtlTooLong => ErrorCode::Invalid,
            CryptoError::SenderMismatch => ErrorCode::BadSignature,
            CryptoError::Forbidden(_) => ErrorCode::Forbidden,
            CryptoError::NeedsGrant => ErrorCode::NeedsGrant,
            CryptoError::BadGrant(_) => ErrorCode::Forbidden,
            CryptoError::BadApproval(_) => ErrorCode::Forbidden,
            CryptoError::Decrypt => ErrorCode::Invalid,
            CryptoError::Mnemonic | CryptoError::SecretEncoding => ErrorCode::Invalid,
            CryptoError::Proto(_) => ErrorCode::Invalid,
        }
    }
}
