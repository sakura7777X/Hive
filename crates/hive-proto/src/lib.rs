//! # hive-proto — the frozen contract
//!
//! Every Hive component (server, agent, CLI, UI) speaks the types defined here.
//! This crate contains **data shapes and pure rules only**: no cryptography, no I/O,
//! no clocks. Signing and verification live in `hive-crypto`; transports live in
//! `hive-server` / `hive-agent`.
//!
//! Map of the crate (plan section in brackets):
//! - [`ids`]        device ids, roles, nonces, recipients
//! - [`keys`]       public keys / signatures as strings (`ed25519:…`, `p256:…`, `x25519:…`)
//! - [`signed`]     `Signed<T>`: a payload plus a detached signature, with domain separation
//! - [`badge`]      badges (工牌) and badge chains back to the root key (§5)
//! - [`policy`]     the permission matrix (§4) as a pure function, plus folder rules (§4.3)
//! - [`envelope`]   signed letters (签名信件): every command is one (§5.4)
//! - [`grant`]      grants (授权凭条), access requests and approvals (§11)
//! - [`revocation`] revocations and root restores (§5.5)
//! - [`invite`]     invites and enrollment (new device joins; B adds its C)
//! - [`heartbeat`]  heartbeats and road status (§8.4)
//! - [`device`]     dashboard views (§12)
//! - [`files`]      shelves, depot, client folders (§10)
//! - [`exec`]       command execution and process lists (§11.4, §12.2)
//! - [`net`]        EasyTier network assignments handed to devices (§6)
//! - [`release`]    signed release manifests and rollout orders (§13)
//! - [`audit`]      hash-chained audit events (§5.6)
//! - [`ws`]         device ⇄ front-desk WebSocket frames
//! - [`ui`]         UI API DTOs shared by the server (web) and the agent (desktop)
//! - [`limits`]     protocol constants (timeouts, sizes, intervals)

pub mod audit;
pub mod badge;
pub mod device;
pub mod envelope;
pub mod error;
pub mod exec;
pub mod files;
pub mod grant;
pub mod heartbeat;
pub mod ids;
pub mod invite;
pub mod keys;
pub mod limits;
pub mod net;
pub mod policy;
pub mod release;
pub mod revocation;
pub mod signed;
pub mod ui;
pub mod ws;

pub use error::ProtoError;
pub use ids::{DeviceId, Nonce, Recipient, Role, UnixTime};
pub use keys::{EncPublicKey, PublicKey, SignatureBytes};
pub use signed::{Signed, SignedType};

/// Protocol version carried in every signed payload (`v` field).
pub const PROTO_VERSION: u8 = 1;
