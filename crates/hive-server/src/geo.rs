//! Offline IP geolocation for the device world map (decision D-26).
//!
//! Only the coarse city/country label and rounded coordinates are stored;
//! IP addresses are never persisted or logged.

use crate::{lights, road, roster::Device, state::App};
use futures::future::BoxFuture;
use hive_proto::{DeviceId, Role, device::GeoHint, ui::UiEvent};
use std::{
    fs,
    net::IpAddr,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

const RELOAD_EVERY: Duration = Duration::from_secs(24 * 3600);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

pub trait GeoLookup: Send + Sync {
    fn lookup(&self, ip: IpAddr) -> Option<GeoHint>;

    /// Resolve a host name to a public IP (used when the VPS connects from a private IP).
    fn resolve(&self, host: &str) -> BoxFuture<'_, Option<IpAddr>> {
        let host = host.to_string();
        Box::pin(async move { resolve_public_ip(&host).await })
    }
}

/// Test/disabled implementation that never touches the filesystem or network.
#[cfg(test)]
pub struct NoopLookup;

#[cfg(test)]
impl GeoLookup for NoopLookup {
    fn lookup(&self, _: IpAddr) -> Option<GeoHint> {
        None
    }

    fn resolve(&self, _: &str) -> BoxFuture<'_, Option<IpAddr>> {
        Box::pin(async { None })
    }
}

struct Cached {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    mtime: Option<SystemTime>,
    loaded_at: Option<Instant>,
}

/// Read-only MaxMind/DB-IP `.mmdb` reader with hot reload on mtime change (or daily).
pub struct MmdbLookup {
    path: PathBuf,
    state: Mutex<Cached>,
}

impl MmdbLookup {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::new(Cached {
                reader: None,
                mtime: None,
                loaded_at: None,
            }),
        }
    }
}

impl GeoLookup for MmdbLookup {
    fn lookup(&self, ip: IpAddr) -> Option<GeoHint> {
        let ip = normalize_ip(ip);
        if !is_public_ip(ip) {
            return None;
        }
        let mut state = self.state.lock().unwrap();
        let Ok(mtime) = fs::metadata(&self.path).and_then(|m| m.modified()) else {
            state.reader = None;
            state.mtime = None;
            state.loaded_at = None;
            return None;
        };
        let needs_reload = state.mtime != Some(mtime)
            || state.loaded_at.is_none_or(|t| t.elapsed() >= RELOAD_EVERY);
        if needs_reload {
            state.reader = maxminddb::Reader::open_readfile(&self.path).ok();
            state.mtime = Some(mtime);
            state.loaded_at = Some(Instant::now());
        }
        lookup_in_reader(state.reader.as_ref()?, ip)
    }
}

fn lookup_in_reader(reader: &maxminddb::Reader<Vec<u8>>, ip: IpAddr) -> Option<GeoHint> {
    let result = reader.lookup(ip).ok()?;
    let city = result.decode::<maxminddb::geoip2::City>().ok()??;
    let lat = city.location.latitude?;
    let lon = city.location.longitude?;
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    let lat_milli = (lat * 1000.0).round() as i32;
    let lon_milli = (lon * 1000.0).round() as i32;
    if !(-90_000..=90_000).contains(&lat_milli) || !(-180_000..=180_000).contains(&lon_milli) {
        return None;
    }
    let city_name = city
        .city
        .names
        .english
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let country_code = city
        .country
        .iso_code
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let country_name = city
        .country
        .names
        .english
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let label = match (city_name, country_code, country_name) {
        (Some(c), Some(cc), _) => format!("{c}, {cc}"),
        (Some(c), None, _) => c.to_string(),
        (None, _, Some(cn)) => cn.to_string(),
        (None, Some(cc), None) => cc.to_string(),
        (None, None, None) => return None,
    };
    Some(GeoHint {
        label,
        lat_milli,
        lon_milli,
        auto: true,
    })
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let cgnat = a == 100 && (b & 0xc0) == 64;
            let zero_net = a == 0;
            let reserved = a >= 240;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !cgnat
                && !zero_net
                && !reserved
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
        }
    }
}

async fn resolve_public_ip(host: &str) -> Option<IpAddr> {
    let addrs = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, 443)))
        .await
        .ok()?
        .ok()?;
    addrs
        .map(|a| normalize_ip(a.ip()))
        .find(|ip| is_public_ip(*ip))
}

/// Look up the connecting device's rough city/country and update `auto_location`
/// only if it changed. Never stores or logs the IP address.
pub async fn update_device(app: &App, id: &DeviceId, role: Role, peer_ip: IpAddr) {
    let ip = normalize_ip(peer_ip);
    let lookup_ip = if is_public_ip(ip) {
        Some(ip)
    } else if role == Role::S {
        match app.config.public_url.host_str() {
            Some(host) => app
                .geo
                .resolve(host)
                .await
                .map(normalize_ip)
                .filter(|ip| is_public_ip(*ip)),
            None => None,
        }
    } else {
        None
    };
    let Some(lookup_ip) = lookup_ip else {
        return;
    };
    let Some(mut hint) = app.geo.lookup(lookup_ip) else {
        return;
    };
    hint.auto = true;
    let id = id.clone();
    let _ = app
        .tx(move |ctx| {
            let Some(mut d) = Device::find(ctx.db, &id)? else {
                return Ok(());
            };
            if d.auto_location.as_ref() == Some(&hint) {
                return Ok(());
            }
            let prev_effective = d.effective_location();
            d.auto_location = Some(hint);
            d.save(ctx)?;
            if d.effective_location() != prev_effective {
                ctx.event(UiEvent::Device {
                    device: Box::new(lights::view(&d, road::generation(ctx.db)?)),
                });
            }
            Ok(())
        })
        .await;
}
