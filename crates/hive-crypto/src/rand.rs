//! Randomness helpers (OS CSPRNG via `getrandom`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hive_proto::Nonce;

/// `N` bytes from the operating system's CSPRNG. Panics only if the OS cannot provide
/// randomness at all, in which case nothing secure can be done anyway.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system randomness unavailable");
    b
}

/// A fresh one-time number for letters, grants, invites…
pub fn new_nonce() -> Nonce {
    Nonce::from_bytes(random_bytes::<16>())
}

/// A random badge serial.
pub fn new_serial() -> u64 {
    u64::from_le_bytes(random_bytes::<8>())
}

/// 32 random bytes, base64url without padding (invite secrets).
pub fn random_secret_b64() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Random base62 string of `len` chars (unbiased rejection sampling).
pub fn random_base62(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        for b in random_bytes::<32>() {
            // 248 = 62 * 4: values >= 248 would bias the distribution.
            if b < 248 && out.len() < len {
                out.push(BASE62[(b % 62) as usize] as char);
            }
        }
    }
    out
}

/// Random lowercase hex string of `len` chars.
pub fn random_hex(len: usize) -> String {
    let mut s = String::with_capacity(len + 64);
    while s.len() < len {
        s.push_str(&hex::encode(random_bytes::<32>()));
    }
    s.truncate(len);
    s
}

/// A meaningless network name, e.g. `hv-7Qm2xK9pLa` (plan §6.1: never meaningful names).
pub fn network_name() -> String {
    format!("hv-{}", random_base62(10))
}

/// A device id from a human hint: `"Worker 7!"` → `worker-7-3f9a`.
pub fn device_id_from_hint(hint: &str) -> hive_proto::DeviceId {
    let mut slug: String = hint
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug = slug.trim_matches('-');
    let slug: String = slug.chars().take(30).collect();
    let slug = slug.trim_end_matches('-');
    let base = if slug.is_empty() { "dev" } else { slug };
    let id = format!("{base}-{}", random_hex(4));
    hive_proto::DeviceId::parse(&id).unwrap_or_else(|_| {
        hive_proto::DeviceId::parse(&format!("dev-{}", random_hex(4))).expect("valid")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_ne!(new_nonce(), new_nonce());
        assert_eq!(random_base62(10).len(), 10);
        assert!(network_name().starts_with("hv-"));
        assert_eq!(random_hex(64).len(), 64);
        let id = device_id_from_hint("Worker 7!");
        assert!(id.as_str().starts_with("worker-7-"), "{id}");
        let id = device_id_from_hint("我的电脑");
        assert!(id.as_str().starts_with("dev-"), "{id}");
    }
}
