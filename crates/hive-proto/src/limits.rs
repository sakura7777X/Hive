//! Protocol constants. Change them here, nowhere else.

/// Heartbeat interval (plan §8.2).
pub const HEARTBEAT_SECS: u64 = 30;
/// Agent checks the road every this many seconds (plan §7.3, §8.3).
pub const ROAD_CHECK_SECS: u64 = 10;
/// Light is green when a heartbeat arrived within this window.
pub const GREEN_WITHIN_SECS: i64 = 90;
/// Light turns red after this long without a heartbeat.
pub const RED_AFTER_SECS: i64 = 180;

/// Default lifetime of a letter (plan §5.4).
pub const ENVELOPE_DEFAULT_TTL_SECS: i64 = 60;
/// Longest lifetime a letter may claim (mailbox deliveries while the road is down).
pub const ENVELOPE_MAX_TTL_SECS: i64 = 15 * 60;
/// Tolerated clock difference between devices. Devices never set their clock from the
/// front desk; they only report the skew (decision D-11).
pub const MAX_CLOCK_SKEW_SECS: i64 = 90;
/// Skew above which the dashboard warns.
pub const WARN_CLOCK_SKEW_SECS: i64 = 30;

/// Default lifetime of an access request waiting in an inbox.
pub const REQUEST_DEFAULT_TTL_SECS: i64 = 24 * 3600;
/// Approvals are valid for this long after signing.
pub const APPROVAL_TTL_SECS: i64 = 10 * 60;

/// Reconnect backoff to the front desk: 1, 2, 4 … up to this, plus jitter (plan §8.3).
pub const RECONNECT_MAX_SECS: u64 = 60;

/// Renew a badge when less than this remains (A's agent re-signs automatically).
pub const BADGE_RENEW_BEFORE_SECS: i64 = 90 * 86_400;
/// Renew a road credential when less than this remains.
pub const CREDENTIAL_RENEW_BEFORE_SECS: i64 = 15 * 86_400;
/// Default road credential lifetime.
pub const CREDENTIAL_TTL_SECS: i64 = 30 * 86_400;

/// A phone's card: long, because changing it means importing a file by hand (D-27).
pub const PHONE_CARD_TTL_SECS: i64 = 180 * 86_400;
/// The owner is reminded this long before a phone's card runs out.
pub const PHONE_WARN_BEFORE_SECS: i64 = 14 * 86_400;
pub const PHONES_MAX: usize = 10;

/// Plaintext file bytes. Browser multipart transfers use this raw limit directly.
pub const RELAY_FILE_MAX: u64 = 50 * 1024 * 1024;
/// Compact SealedFile JSON: field syntax, canonical X25519 key, nonce, hex hash,
/// then unpadded base64url of ciphertext including the 16-byte authentication tag.
pub const RELAY_SEALED_MAX: usize =
    55 + 50 + 32 + 64 + ((RELAY_FILE_MAX as usize + 16) * 4).div_ceil(3);
/// Standard padded base64 on the device WebSocket, plus room for signed metadata.
pub const RELAY_BODY_MAX: usize = RELAY_SEALED_MAX.div_ceil(3) * 4;
pub const DESK_JSON_MAX: usize = 2 * 1024 * 1024;
pub const DESK_FRAME_MAX: usize = DESK_JSON_MAX + RELAY_BODY_MAX;
/// Chunk size for transfers over the road.
pub const CHUNK_SIZE: u64 = 8 * 1024 * 1024;
/// Avatar size limit (bytes of the data URL).
pub const AVATAR_MAX: usize = 96 * 1024;
/// Public relays on the owner's list.
pub const RELAY_NODES_MAX: usize = 32;

/// Default per-sender quota on someone else's public shelf (plan §10.5).
pub const QUOTA_PUBLIC_PER_SENDER: u64 = 10 * 1024 * 1024 * 1024;
/// Default quota for a C writing into its exclusive folder on B.
pub const QUOTA_CLIENT_FOLDER: u64 = 2 * 1024 * 1024 * 1024;
/// Default per-sender quota in the depot.
pub const QUOTA_DEPOT_PER_SENDER: u64 = 50 * 1024 * 1024 * 1024;
/// Depot auto-clean age.
pub const DEPOT_RETENTION_SECS: i64 = 30 * 86_400;

/// Exec defaults.
pub const EXEC_DEFAULT_TIMEOUT_SECS: u64 = 600;
pub const EXEC_OUTPUT_CAP: usize = 1024 * 1024;

/// Standby relay switch (plan §7.3, decision D-07 revised). Two online devices that cannot
/// reach each other for this long turn the standby relay on.
pub const FALLBACK_ON_AFTER_SECS: i64 = 30;
/// A B that cannot reach its C for this long turns it on (longer: a C that is merely
/// rebooting looks the same from the B's side).
pub const FALLBACK_LINE_ON_AFTER_SECS: i64 = 120;
/// Only Cs heard from within this window count as "should be reachable".
pub const FALLBACK_LINE_RECENT_SECS: i64 = 10 * 60;
/// First try at switching the standby relay off; doubles after each failed try.
pub const FALLBACK_OFF_PROBE_FIRST_SECS: i64 = 10 * 60;
pub const FALLBACK_OFF_PROBE_MAX_SECS: i64 = 4 * 3600;
/// After switching off by itself, anything unreachable within this window switches it
/// straight back on (and doubles the wait before the next try).
pub const FALLBACK_PROBE_WINDOW_SECS: i64 = 90;
/// After the desk restarts it knows nothing about who is online; it does not switch the
/// standby relay off before devices have had this long to reconnect and report (review F-08).
pub const FALLBACK_RESTART_GRACE_SECS: i64 = 3 * 60;
/// Default TCP port of the standby relay on the VPS.
pub const RELAY_PORT: u16 = 11020;

/// Rekeying the road (decision D-24). `road.rekey` letters beyond this per hour wait for the
/// owner (rekeys caused by revocations do not count).
pub const REKEY_PER_HOUR: u32 = 3;
/// With shared admission the network secret is rekeyed this often.
pub const SHARED_REKEY_EVERY_SECS: i64 = 30 * 86_400;
/// After a rekey the standby relay controller neither switches on nor probes off for this
/// long: devices are still moving and their reports describe the old network.
pub const REKEY_SETTLE_SECS: i64 = 120;
/// A rekey counts as finished when every valid device moved, or after this long.
pub const REKEY_DONE_AFTER_SECS: i64 = 7 * 86_400;
/// On start an agent first tries the desk this long for a fresh road config before it
/// starts the road from its saved one (D-24: a device that missed a rekey must not join
/// the old network, where a revoked device may wait).
pub const BOOT_DESK_FIRST_SECS: u64 = 10;
/// At most this many extra road ports per device (tcp + udp).
pub const ROAD_OPEN_PORTS_MAX: usize = 16;

/// Web entry (plan §15).
pub const WEB_FIRST_LOGIN_MAX_FAILS: u32 = 3;
pub const WEB_LOGIN_MAX_FAILS: u32 = 5;
pub const WEB_SESSION_SECS: i64 = 12 * 3600;

/// A-safety rate limit (plan §5.6): more revocations than this per hour wait for the owner.
pub const A_REVOCATIONS_PER_HOUR: u32 = 3;

/// Default peer API port of the agent on the road.
pub const PEER_API_PORT: u16 = 7443;
/// Default local API port of the agent (127.0.0.1 only).
pub const LOCAL_API_PORT: u16 = 7480;
