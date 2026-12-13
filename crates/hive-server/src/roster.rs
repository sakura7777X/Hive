use crate::{
    db::{all, get, put},
    fallback, now,
    road::Card,
    state::Ctx,
};
use anyhow::{Context, Result, ensure};
use hive_proto::{
    DeviceId, Role,
    audit::AuditKind,
    badge::{BadgeBody, BadgeChain, HolderKind},
    device::DeviceMeta,
    heartbeat::Heartbeat,
    ids::Platform,
    limits::{CREDENTIAL_TTL_SECS, PEER_API_PORT},
    net::{AssignmentPhase, NetKind, NetworkAssignment, RelayData, RoadAuth},
    ws::{CLineReport, PeerEntry, ServerFrame},
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Serialize, Deserialize)]
pub struct Device {
    pub badge: BadgeBody,
    pub chain: BadgeChain,
    pub meta: DeviceMeta,
    pub revoked: bool,
    pub assignment: Option<NetworkAssignment>,
    pub credential: Option<String>,
    pub expires: i64,
    pub platform: Platform,
    pub hostname: Option<String>,
    pub version: Option<String>,
    pub hb: Option<Heartbeat>,
    pub seen: Option<i64>,
    pub since: Option<i64>,
    pub line: Option<String>,
    pub update: Option<String>,
    pub revision: u64,
    pub red_alert: bool,
}

impl Device {
    pub fn all(db: &Connection) -> Result<Vec<Self>> {
        all(db, "device")
    }
    pub fn find(db: &Connection, id: &DeviceId) -> Result<Option<Self>> {
        get(db, "device", id.as_str())
    }
    pub fn load(db: &Connection, id: &DeviceId) -> Result<Self> {
        Self::find(db, id)?.context("unknown device")
    }
    pub fn id(&self) -> &DeviceId {
        &self.badge.device_id
    }
    pub fn save(&self, ctx: &Ctx) -> Result<()> {
        put(ctx.db, "device", self.id().as_str(), self)
    }
    pub fn matches(&self, b: &BadgeBody) -> Result<()> {
        let old = &self.badge;
        ensure!(
            !self.revoked
                && b.device_id == old.device_id
                && b.pubkey == old.pubkey
                && b.holder == old.holder
                && b.role == old.role
                && b.manager == old.manager
                && b.enc_pubkey == old.enc_pubkey
        );
        Ok(())
    }
    pub fn register(ctx: &Ctx, badge: BadgeBody, chain: BadgeChain) -> Result<Self> {
        if let Some(mut d) = Self::find(ctx.db, &badge.device_id)? {
            d.matches(&badge)?;
            if badge.valid_until > d.badge.valid_until {
                d.badge = badge;
                d.chain = chain;
            }
            return Ok(d);
        }
        ensure!(
            !Self::all(ctx.db)?
                .iter()
                .any(|d| d.badge.pubkey == badge.pubkey)
        );
        let meta = DeviceMeta {
            name: badge.name.clone(),
            ..Default::default()
        };
        Ok(Self {
            badge,
            chain,
            meta,
            revoked: false,
            assignment: None,
            credential: None,
            expires: 0,
            platform: Platform::Other,
            hostname: None,
            version: None,
            hb: None,
            seen: None,
            since: None,
            line: None,
            update: None,
            revision: 0,
            red_alert: false,
        })
    }
    pub fn ip(&self) -> Option<String> {
        self.assignment
            .as_ref()
            .map(|a| a.ipv4.split('/').next().unwrap().into())
    }
    pub fn main(&self) -> bool {
        self.badge.holder == HolderKind::Agent && self.badge.role != Role::C
    }
    pub fn assignments(&self) -> Vec<NetworkAssignment> {
        self.assignment.iter().cloned().collect()
    }
    pub fn assign(&mut self, ctx: &mut Ctx, card: Option<Card>) -> Result<()> {
        ensure!(self.main() && !self.revoked);
        let road = &ctx.app.config.road;
        let vps = self.badge.role == Role::S;
        let (network_name, network_secret): (String, String) =
            get(ctx.db, "system", "main")?.context("missing network")?;
        let subnet = road.main_subnet;
        let ipv4 = if let Some(a) = &self.assignment {
            a.ipv4.clone()
        } else {
            let taken: HashSet<_> = Self::all(ctx.db)?.iter().filter_map(Self::ip).collect();
            let ip = subnet
                .hosts()
                .enumerate()
                .find(|(n, ip)| (*n == 0) == vps && !taken.contains(&ip.to_string()))
                .context("subnet full")?
                .1;
            format!("{ip}/{}", subnet.prefix_len())
        };
        let auth = if matches!(self.badge.role, Role::A | Role::S) {
            RoadAuth::Secret { network_secret }
        } else if let Some(card) = card {
            ensure!(
                ctx.db.execute(
                    "DELETE FROM retire WHERE credential=? AND deadline>? AND revision IS NULL",
                    params![card.id, now()]
                )? == 1
            );
            if let Some(old) = self.credential.replace(card.id) {
                ctx.db.execute(
                    "INSERT INTO retire VALUES(?,?,?,?)",
                    params![old, self.id().as_str(), now() + 3600, self.revision + 1],
                )?;
            }
            self.expires = now() + CREDENTIAL_TTL_SECS;
            RoadAuth::Credential {
                credential: card.secret,
            }
        } else {
            ensure!(self.expires > now());
            self.assignment
                .as_ref()
                .context("card required")?
                .auth
                .clone()
        };
        let mut a = NetworkAssignment {
            id: "main".into(),
            kind: NetKind::Main,
            network_name,
            auth,
            ipv4,
            peers: road.peers.clone(),
            listeners: if vps {
                &road.vps_listeners
            } else {
                &road.member_listeners
            }
            .clone(),
            relay_data: if vps && !fallback::load(ctx.db)?.state.enabled {
                RelayData::ControlOnly
            } else {
                RelayData::Normal
            },
            private_mode: !vps,
            secure_mode: true,
            relay_network_whitelist: if vps { Some(whitelist(ctx.db)?) } else { None },
            phase: AssignmentPhase::Active,
            revision: self.revision,
        };
        if self.assignment.as_ref() != Some(&a) {
            self.revision += 1;
            a.revision = self.revision;
            self.assignment = Some(a);
            ctx.send(
                self.id(),
                ServerFrame::Assignments {
                    assignments: self.assignments(),
                },
            );
            ctx.audit(
                AuditKind::Rekey,
                None,
                Some(self.id()),
                "Main assignment changed",
            )?;
        }
        Ok(())
    }
}
pub fn applied(ctx: &mut Ctx, id: &DeviceId, network: String, revision: u64) -> Result<()> {
    let d = Device::load(ctx.db, id)?;
    ensure!(network == "main" && revision == d.revision);
    ctx.db.execute(
        "UPDATE retire SET deadline=0 WHERE device=? AND revision<=?",
        params![id.as_str(), revision],
    )?;
    ctx.after(|s| s.cleanup.notify_one());
    ctx.audit(AuditKind::Rekey, Some(id), None, "Assignment applied")
}
pub fn directory(db: &Connection) -> Result<Vec<PeerEntry>> {
    Ok(Device::all(db)?
        .into_iter()
        .filter(Device::main)
        .map(|d| PeerEntry {
            ipv4: d.ip(),
            device_id: d.badge.device_id,
            role: d.badge.role,
            manager: d.badge.manager,
            name: d.meta.name,
            pubkey: d.badge.pubkey,
            enc_pubkey: d.badge.enc_pubkey,
            peer_port: PEER_API_PORT,
            revoked: d.revoked,
        })
        .collect())
}
pub fn changed(ctx: &mut Ctx) -> Result<()> {
    ctx.broadcast(ServerFrame::Directory {
        peers: directory(ctx.db)?,
    });
    Ok(())
}
fn whitelist(db: &Connection) -> Result<Vec<String>> {
    let mut names: Vec<_> = Device::all(db)?
        .into_iter()
        .filter(|d| !d.revoked)
        .filter_map(|d| d.line)
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}
pub fn refresh_vps(ctx: &mut Ctx) -> Result<()> {
    for mut d in Device::all(ctx.db)? {
        if !d.revoked && d.badge.role == Role::S {
            d.assign(ctx, None)?;
            d.save(ctx)?;
        }
    }
    Ok(())
}
pub fn report(ctx: &mut Ctx, b: &BadgeBody, lines: Vec<CLineReport>) -> Result<()> {
    ensure!(b.role == Role::B);
    for mut d in Device::all(ctx.db)? {
        if d.badge.manager.as_ref() == Some(&b.device_id) {
            d.line = None;
            d.save(ctx)?;
        }
    }
    let mut seen = HashSet::new();
    for line in lines {
        let c = ctx.app.verify(&line.c_chain)?.leaf;
        ensure!(
            c.role == Role::C
                && c.manager.as_ref() == Some(&b.device_id)
                && c.device_id == line.c
                && c.holder == HolderKind::Agent
        );
        ensure!(
            seen.insert(line.c)
                && (1..=128).contains(&line.network_name.len())
                && line
                    .network_name
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
        );
        let mut d = Device::register(ctx, c, line.c_chain)?;
        d.line = Some(line.network_name);
        d.save(ctx)?;
    }
    refresh_vps(ctx)?;
    ctx.audit(
        AuditKind::Rekey,
        Some(&b.device_id),
        None,
        "Private lines reported",
    )
}
