//! Shelves and folders (plan §10).
//!
//! | folder        | lives on | path (default)                         |
//! |---------------|----------|----------------------------------------|
//! | `Public`      | X, A, B  | `~/Hive/Public` (`%USERPROFILE%\Hive\Public`) |
//! | `Client{c}`   | B        | `~/Hive/Clients/<c device id>`          |
//! | `Inbox`       | C        | `~/Hive/Inbox`                          |
//! | `Depot`       | D        | `/srv/hive/depot`                       |
//! | `Path`        | any      | absolute path (full access only)        |
//!
//! Paths inside a folder are relative, `/`-separated, and sanitized by the receiver
//! (`hive_crypto` has no say here; see `hive-agent`'s `files::sanitize`).

use serde::{Deserialize, Serialize};

use crate::ids::{DeviceId, UnixTime};

/// Which folder an operation targets.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Folder {
    Public,
    Depot,
    /// The B–C exclusive folder on a B, for the C with this id.
    Client {
        c: DeviceId,
    },
    /// C's inbox (on the C).
    Inbox,
    /// Arbitrary absolute path on the target (needs full access).
    Path,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    List,
    Get,
    Put,
    Delete,
}

/// Who put a file on a shelf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileOwner {
    /// Put there by the machine's owner directly on disk (only the owner or A via exec can delete).
    Local,
    /// Uploaded through Hive by this device.
    Device { id: DeviceId },
}

/// One entry in a listing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative path inside the folder, `/`-separated.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: UnixTime,
    /// Hex SHA-256 when known (recorded at upload).
    pub sha256: Option<String>,
    pub owner: FileOwner,
    /// Convenience for UIs: `owner == caller`.
    pub mine: bool,
    /// Depot auto-clean time, if any.
    pub expires_at: Option<UnixTime>,
}

/// `files.list` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListParams {
    pub folder: Folder,
    /// Sub-directory inside the folder (or absolute path for `Folder::Path`). Empty = root.
    #[serde(default)]
    pub path: String,
}

/// `files.get` parameters. The response body streams the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetParams {
    pub folder: Folder,
    pub path: String,
    /// Resume from this byte offset.
    #[serde(default)]
    pub offset: u64,
}

/// `files.put` parameters. The request body streams the file; the envelope's
/// `body_sha256` must equal `sha256` and is checked after the last byte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutParams {
    pub folder: Folder,
    /// Desired relative path (file name). The receiver sanitizes it and never overwrites
    /// someone else's file: it renames to `name (2).ext` instead.
    pub path: String,
    pub size: u64,
    /// Hex SHA-256 of the whole file.
    pub sha256: String,
    /// Upload id for resumable chunked uploads (same id + offset continues).
    #[serde(default)]
    pub upload_id: Option<String>,
    #[serde(default)]
    pub offset: u64,
}

/// `files.delete` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteParams {
    pub folder: Folder,
    pub path: String,
}

/// Result of a successful put.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutResult {
    /// Final relative path (may differ from the request after sanitizing / renaming).
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// True while a chunked upload is still incomplete.
    #[serde(default)]
    pub partial: bool,
}

/// Per-sender usage on a target folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    pub used: u64,
    pub limit: u64,
}

/// A small file sealed to the recipient's X25519 key, relayed by the front desk when the
/// road is down (≤ `limits::RELAY_FILE_MAX`). The front desk cannot read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedFile {
    /// Ephemeral X25519 public key (`x25519:…`) used for this file.
    pub ephemeral: String,
    /// base64url ciphertext (XChaCha20-Poly1305) of the file bytes.
    pub ciphertext: String,
    /// base64url 24-byte nonce.
    pub nonce: String,
    /// Hex SHA-256 of the plaintext (checked after decryption).
    pub sha256: String,
}
