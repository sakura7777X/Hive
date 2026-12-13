use thiserror::Error;

/// Errors produced while parsing or validating wire data (never contains secrets).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    #[error("invalid device id: {0}")]
    InvalidDeviceId(String),
    #[error("invalid nonce")]
    InvalidNonce,
    #[error("invalid key encoding: {0}")]
    InvalidKey(String),
    #[error("invalid signature encoding")]
    InvalidSignature,
    #[error("invalid base64 payload")]
    InvalidBase64,
    #[error("invalid json payload: {0}")]
    InvalidJson(String),
    #[error("invalid code: {0}")]
    InvalidCode(String),
    #[error("invalid value: {0}")]
    Invalid(String),
}
