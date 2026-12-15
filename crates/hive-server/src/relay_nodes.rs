use crate::{
    config::Road,
    db::{get, put},
    http::Fault,
    roster::Device,
    state::Ctx,
};
use anyhow::{Result, bail, ensure};
use hive_proto::{
    DeviceId,
    audit::AuditKind,
    envelope::{ErrorCode, RelayConfig, RelayNodesParams},
    limits::RELAY_NODES_MAX,
};
use std::collections::HashSet;
use url::Url;

const KEY: &str = "relay_nodes";
const NOTE_MAX_CHARS: usize = 200;
const URI_MAX_LEN: usize = 512;

pub fn initial(road: &Road) -> Vec<RelayConfig> {
    road.peers
        .iter()
        .map(|p| RelayConfig {
            uri: p.uri.clone(),
            secure: p.secure,
            enabled: true,
            note: String::new(),
        })
        .collect()
}

pub fn load(ctx: &Ctx) -> Result<Vec<RelayConfig>> {
    Ok(match get::<Vec<RelayConfig>>(ctx.db, "system", KEY)? {
        Some(nodes) => nodes,
        None => initial(&ctx.app.config.road),
    })
}

pub fn validate(nodes: &[RelayConfig], own_host: Option<&str>) -> Result<()> {
    ensure!(nodes.len() <= RELAY_NODES_MAX, Fault(ErrorCode::Invalid));
    let own = own_host
        .map(|h| h.trim_end_matches('.'))
        .filter(|h| !h.is_empty());
    let mut seen = HashSet::new();
    for node in nodes {
        ensure!(
            node.note.chars().count() <= NOTE_MAX_CHARS,
            Fault(ErrorCode::Invalid)
        );
        ensure!(
            !node.uri.is_empty()
                && node.uri.len() <= URI_MAX_LEN
                && !node
                    .uri
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control()),
            Fault(ErrorCode::Invalid)
        );
        let url = Url::parse(&node.uri).map_err(|_| Fault(ErrorCode::Invalid))?;
        ensure!(!url.cannot_be_a_base(), Fault(ErrorCode::Invalid));
        ensure!(
            matches!(
                url.scheme(),
                "tcp" | "udp" | "ws" | "wss" | "quic" | "txt" | "srv"
            ),
            Fault(ErrorCode::Invalid)
        );
        let rest = node
            .uri
            .get(url.scheme().len()..)
            .and_then(|s| s.strip_prefix("://"))
            .ok_or(Fault(ErrorCode::Invalid))?;
        let authority = rest.split('/').next().unwrap_or("");
        ensure!(!authority.contains('@'), Fault(ErrorCode::Invalid));
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            Fault(ErrorCode::Invalid)
        );
        let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
            bail!(Fault(ErrorCode::Invalid));
        };
        let norm_host = host.trim_end_matches('.');
        if let Some(own) = own {
            ensure!(
                !norm_host.eq_ignore_ascii_case(own),
                Fault(ErrorCode::Invalid)
            );
        }
        let dedup_key = format!(
            "{}://{}{}{}",
            url.scheme(),
            norm_host.to_ascii_lowercase(),
            url.port().map_or(String::new(), |p| format!(":{p}")),
            url.path()
        );
        ensure!(seen.insert(dedup_key), Fault(ErrorCode::Invalid));
    }
    Ok(())
}

pub fn replace(ctx: &mut Ctx, actor: &DeviceId, params: RelayNodesParams) -> Result<()> {
    validate(&params.nodes, ctx.app.config.public_url.host_str())?;
    put(ctx.db, "system", KEY, &params.nodes)?;
    let live: HashSet<DeviceId> = ctx.app.live.lock().unwrap().keys().cloned().collect();
    for mut d in Device::all(ctx.db)? {
        if d.valid_main() && live.contains(d.id()) && d.assign(ctx, None).is_ok() {
            d.save(ctx)?;
        }
    }
    ctx.audit(
        AuditKind::Rekey,
        Some(actor),
        None,
        &format!("Relay nodes updated ({})", params.nodes.len()),
    )
}
