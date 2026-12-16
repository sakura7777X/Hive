use crate::{
    db::{all, get, put},
    fallback, now,
    road::{self, Card},
    state::Ctx,
};
use anyhow::{Context, Result, ensure};
use hive_proto::{
    DeviceId, Role,
    audit::AuditKind,
    badge::{BadgeBody, BadgeChain, HolderKind},
    device::{DeviceMeta, GeoHint},
    heartbeat::Heartbeat,
    ids::Platform,
    limits::{CREDENTIAL_TTL_SECS, PEER_API_PORT},
    net::{
        AssignmentPhase, BootstrapPeer, NetKind, NetworkAssignment, RelayData, RoadAdmission,
        RoadAuth,
    },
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
    /// The S device's standby relay while the fallback is on (decision D-07, revised).
    #[serde(default)]
    pub relay: Option<NetworkAssignment>,
    /// The port its peer API listens on, as it said in its hello (review F-21).
    #[serde(default)]
    pub peer_port: Option<u16>,
    /// Location looked up from the public IP on connect (owner's `meta.location` wins).
    #[serde(default)]
    pub auto_location: Option<GeoHint>,
    /// The owner wants everything to and from this device to go through the front desk.
    #[serde(default)]
    pub prefer_desk: bool,
    /// Its pass card carries the group of the owner's own devices (D-27). Cards from before
    /// that are replaced once.
    #[serde(default)]
    pub own_card: bool,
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
            relay: None,
            peer_port: None,
            auto_location: None,
            prefer_desk: false,
            own_card: false,
        })
    }
    pub fn effective_location(&self) -> Option<GeoHint> {
        self.meta
            .location
            .clone()
            .or_else(|| self.auto_location.clone())
    }
    pub fn ip(&self) -> Option<String> {
        self.assignment
            .as_ref()
            .map(|a| a.ipv4.split('/').next().unwrap().into())
    }
    pub fn main(&self) -> bool {
        self.badge.holder == HolderKind::Agent && self.badge.role != Role::C
    }
    pub fn valid_main(&self) -> bool {
        // Registration verified the chain; revocation updates `revoked` for the
        // entire chain. Issuer badges can expire before the device's own badge.
        let t = now();
        self.main()
            && !self.revoked
            && self.badge.valid_until >= t
            && self
                .chain
                .0
                .iter()
                .skip(1)
                .all(|link| link.decode_unverified().is_ok_and(|b| b.valid_until >= t))
    }
    /// Its card dates from before the owner's group (D-27).
    pub fn lacks_own_group(&self) -> bool {
        self.badge.role == Role::X && self.credential.is_some() && !self.own_card
    }
    pub fn holds_secret(&self, admission: RoadAdmission) -> bool {
        self.main()
            && (admission == RoadAdmission::Shared || matches!(self.badge.role, Role::A | Role::S))
    }
    pub fn assignments(&self) -> Vec<NetworkAssignment> {
        self.assignment.iter().chain(&self.relay).cloned().collect()
    }
    pub fn assigned(&self, generation: u64) -> bool {
        self.assignment
            .as_ref()
            .is_some_and(|a| a.generation == generation)
    }
    /// The generation its main network **runs** (D-24): a saved config that EasyTier does
    /// not run, or a stopped road, is no evidence of having moved (review G-02).
    /// Its road is off, by choice or by configuration: nobody can reach it there.
    pub fn road_off(&self) -> bool {
        self.hb
            .as_ref()
            .is_some_and(|h| h.road.mode == hive_proto::heartbeat::RoadMode::Stopped)
    }
    /// It never joins the road; everything goes through this desk.
    pub fn desk_only(&self) -> bool {
        self.hb.as_ref().is_some_and(|h| h.road.desk_only)
    }
    pub fn reported_generation(&self) -> Option<u64> {
        let road = &self.hb.as_ref()?.road;
        if road.mode == hive_proto::heartbeat::RoadMode::Stopped {
            return None;
        }
        road.networks
            .iter()
            .find(|n| n.id == "main" && n.running)?
            .generation
    }
    /// An agent too old to know generations: it reports a main network without one. A new
    /// agent still waiting for its first assignment reports no main network (review G-06).
    pub fn lacks_generations(&self) -> bool {
        self.hb.as_ref().is_some_and(|h| {
            h.road
                .networks
                .iter()
                .any(|n| n.id == "main" && n.generation.is_none())
        })
    }
    pub fn assign(&mut self, ctx: &mut Ctx, card: Option<Card>) -> Result<()> {
        ensure!(self.valid_main());
        let road = &ctx.app.config.road;
        let admission = road::admission(ctx.db)?;
        let secure_mode = admission == RoadAdmission::Credential;
        let generation = road::generation(ctx.db)?;
        let vps = self.badge.role == Role::S;
        if !vps && crate::rekey::waiting(ctx.db)? {
            ensure!(card.is_none());
            return Ok(());
        }
        let (network_name, network_secret): (String, String) =
            get(ctx.db, "system", "main")?.context("missing network")?;
        let ipv4 = match &self.assignment {
            Some(a) => a.ipv4.clone(),
            None => free_address(ctx, vps)?,
        };
        let auth = if self.holds_secret(admission) {
            ensure!(card.is_none());
            self.credential = None;
            self.own_card = false;
            self.expires = 0;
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
            self.own_card = self.badge.role == Role::X;
            self.expires = now() + CREDENTIAL_TTL_SECS;
            RoadAuth::Credential {
                credential: card.secret,
            }
        } else {
            ensure!(self.credential.is_some() && self.expires > now());
            self.assignment
                .as_ref()
                .filter(|a| {
                    a.network_name == network_name
                        && a.generation == generation
                        && matches!(a.auth, RoadAuth::Credential { .. })
                })
                .context("card required")?
                .auth
                .clone()
        };
        let peers = bootstrap_peers(ctx, vps, secure_mode)?;
        // The VPS's main node never carries data, for the main network or for private lines:
        // it introduces devices to each other. Carrying data is the standby relay's job.
        let mut a = NetworkAssignment {
            id: "main".into(),
            kind: NetKind::Main,
            network_name: network_name.clone(),
            auth,
            ipv4,
            peers,
            listeners: if vps {
                &road.vps_listeners
            } else {
                &road.member_listeners
            }
            .clone(),
            relay_data: if vps {
                RelayData::ControlOnly
            } else {
                RelayData::Normal
            },
            private_mode: !vps,
            secure_mode,
            relay_network_whitelist: vps.then(Vec::new),
            phase: AssignmentPhase::Active,
            generation,
            revision: self.revision,
        };
        let mut relay = None;
        if vps && road.relay_port != 0 && fallback::load(ctx.db)?.state.enabled {
            // The main network itself must be on the list: a node whose own network is
            // missing from its whitelist tells everyone to avoid it for data, and the black
            // hole stays (lab: docs/findings/easytier-netns-lab.md §7).
            let carries = relay_whitelist(ctx.db, &network_name)?;
            relay = Some(NetworkAssignment {
                id: "relay".into(),
                kind: NetKind::Relay,
                network_name,
                auth: a.auth.clone(),
                ipv4: String::new(),
                // Meet the main node first: that is where the list of trusted road
                // credentials comes from.
                peers: road
                    .vps_tcp_port()
                    .map(|p| BootstrapPeer {
                        uri: format!("tcp://127.0.0.1:{p}"),
                        public_key: None,
                    })
                    .into_iter()
                    .collect(),
                listeners: vec![format!("tcp://0.0.0.0:{}", road.relay_port)],
                relay_data: RelayData::Normal,
                private_mode: false,
                secure_mode,
                relay_network_whitelist: Some(carries),
                phase: AssignmentPhase::Active,
                generation,
                revision: self.revision,
            });
        }
        let same_relay = match (&self.relay, &relay) {
            (Some(old), Some(new)) => {
                NetworkAssignment {
                    revision: new.revision,
                    ..old.clone()
                } == *new
            }
            (None, None) => true,
            _ => false,
        };
        if self.assignment.as_ref() != Some(&a) || !same_relay {
            self.revision += 1;
            a.revision = self.revision;
            self.assignment = Some(a);
            self.relay = relay.map(|r| NetworkAssignment {
                revision: self.revision,
                ..r
            });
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
/// A free address of the main network, with prefix. The first one is the VPS's.
pub fn free_address(ctx: &Ctx, vps: bool) -> Result<String> {
    let subnet = ctx.app.config.road.main_subnet;
    let mut taken: HashSet<String> = Device::all(ctx.db)?
        .iter()
        .filter(|d| !vps || d.valid_main())
        .filter_map(Device::ip)
        .map(|ip| format!("{ip}/{}", subnet.prefix_len()))
        .collect();
    taken.extend(crate::phone::list(ctx.db)?.into_iter().map(|p| p.ipv4));
    subnet
        .hosts()
        .enumerate()
        .map(|(n, ip)| (n == 0, format!("{ip}/{}", subnet.prefix_len())))
        .find(|(first, ip)| *first == vps && !taken.contains(ip))
        .map(|(_, ip)| ip)
        .context("subnet full")
}
pub fn applied(ctx: &mut Ctx, id: &DeviceId, network: String, revision: u64) -> Result<()> {
    let d = Device::load(ctx.db, id)?;
    if network == "relay" {
        ensure!(d.badge.role == Role::S);
        return ctx.audit(AuditKind::Fallback, Some(id), None, "Standby relay applied");
    }
    ensure!(network == "main" && revision == d.revision);
    ctx.db.execute(
        "UPDATE retire SET deadline=0 WHERE device=? AND revision<=?",
        params![id.as_str(), revision],
    )?;
    ctx.after(|s| s.cleanup.notify_one());
    ctx.audit(AuditKind::Rekey, Some(id), None, "Assignment applied")
}
fn directory_from(devices: Vec<Device>) -> Vec<PeerEntry> {
    devices
        .into_iter()
        .filter(Device::main)
        .map(|d| PeerEntry {
            // No address while its road is off or it prefers the desk: the others then
            // use the desk at once, instead of first waiting for a road connection.
            ipv4: if d.road_off() || d.prefer_desk {
                None
            } else {
                d.ip()
            },
            device_id: d.badge.device_id,
            role: d.badge.role,
            manager: d.badge.manager,
            name: d.meta.name,
            pubkey: d.badge.pubkey,
            enc_pubkey: d.badge.enc_pubkey,
            peer_port: d.peer_port.unwrap_or(PEER_API_PORT),
            revoked: d.revoked,
        })
        .collect()
}
fn strip_ips(mut peers: Vec<PeerEntry>) -> Vec<PeerEntry> {
    for p in &mut peers {
        p.ipv4 = None;
    }
    peers
}
pub fn directory(db: &Connection) -> Result<Vec<PeerEntry>> {
    Ok(directory_from(Device::all(db)?))
}
pub fn directory_for(db: &Connection, recipient: &Device) -> Result<Vec<PeerEntry>> {
    let peers = directory(db)?;
    Ok(if recipient.prefer_desk {
        strip_ips(peers)
    } else {
        peers
    })
}
pub fn changed(ctx: &mut Ctx) -> Result<()> {
    let devices = Device::all(ctx.db)?;
    let prefer_desk: HashSet<DeviceId> = devices
        .iter()
        .filter(|d| d.prefer_desk)
        .map(|d| d.badge.device_id.clone())
        .collect();
    let normal = directory_from(devices);
    let masked = (!prefer_desk.is_empty()).then(|| ServerFrame::Directory {
        peers: strip_ips(normal.clone()),
    });
    let normal_frame = ServerFrame::Directory { peers: normal };
    ctx.after(move |app| {
        app.live.lock().unwrap().retain(|id, tx| {
            let frame = if prefer_desk.contains(id) {
                masked.as_ref().unwrap_or(&normal_frame)
            } else {
                &normal_frame
            };
            tx.try_send(frame.clone()).is_ok()
        });
    });
    Ok(())
}
/// Who a main-network node connects to first (the same list for every member, D-02):
/// the configured public nodes, the VPS's main node (the always-on introducer) and the
/// standby relay. Both VPS nodes are reached through the desk's own domain (decision 3:
/// everything goes by name, the VPS address changes). The VPS itself gets only the public
/// nodes.
pub fn bootstrap_peers(ctx: &Ctx, vps: bool, secure_mode: bool) -> Result<Vec<BootstrapPeer>> {
    let road = &ctx.app.config.road;
    let host = ctx.app.config.public_url.host_str().unwrap_or_default();
    let ours = |p: &BootstrapPeer| {
        url::Url::parse(&p.uri)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(host)))
            .unwrap_or(false)
    };
    let mut peers: Vec<BootstrapPeer> = crate::relay_nodes::load(ctx)?
        .into_iter()
        .filter(|p| p.enabled && (!secure_mode || p.secure))
        .map(|p| {
            let public_key = road
                .peers
                .iter()
                .find(|cfg| cfg.uri == p.uri)
                .and_then(|cfg| cfg.public_key.clone());
            BootstrapPeer {
                uri: p.uri,
                public_key,
            }
        })
        .filter(|p| !(vps && ours(p)))
        .collect();
    if !vps && !host.is_empty() {
        if !peers.iter().any(&ours)
            && let Some(port) = road.vps_tcp_port()
        {
            peers.push(BootstrapPeer {
                uri: format!("tcp://{host}:{port}"),
                public_key: None,
            });
        }
        if road.relay_port != 0 {
            peers.push(BootstrapPeer {
                uri: format!("tcp://{host}:{}", road.relay_port),
                public_key: None,
            });
        }
    }
    let mut seen = HashSet::new();
    peers.retain(|p| seen.insert(p.uri.clone()));
    Ok(peers)
}
/// Networks the standby relay carries data for: the main network and every private line.
fn relay_whitelist(db: &Connection, main: &str) -> Result<Vec<String>> {
    let mut names = whitelist(db)?;
    names.push(main.to_string());
    names.sort();
    names.dedup();
    Ok(names)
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
        if d.badge.role == Role::S && d.valid_main() {
            d.assign(ctx, None)?;
            d.save(ctx)?;
        }
    }
    Ok(())
}
pub fn report(ctx: &mut Ctx, b: &BadgeBody, lines: Vec<CLineReport>) -> Result<Vec<DeviceId>> {
    ensure!(b.role == Role::B);
    for mut d in Device::all(ctx.db)? {
        if d.badge.manager.as_ref() == Some(&b.device_id) {
            d.line = None;
            d.save(ctx)?;
        }
    }
    let mut seen = HashSet::new();
    let mut registered = Vec::new();
    for line in lines {
        // An expired badge registers nothing anyway: a client that was switched off long ago
        // must not hold up the others either.
        if line
            .c_chain
            .leaf()
            .and_then(|l| l.decode_unverified().ok())
            .is_some_and(|c| now() > c.valid_until)
        {
            tracing::warn!("skipping client {} with an expired badge", line.c);
            continue;
        }
        // Verify the chain without revocations first so a forged entry (wrong manager,
        // mismatched id, invalid name) still rejects the entire report even if revoked.
        let v = hive_crypto::verify_chain(
            &line.c_chain,
            &ctx.app.config.root_pubkey,
            now(),
            &hive_crypto::RevocationSet::new(),
        )?;
        let c = v.leaf;
        ensure!(
            c.role == Role::C
                && c.manager.as_ref() == Some(&b.device_id)
                && c.device_id == line.c
                && c.holder == HolderKind::Agent
        );
        ensure!(
            seen.insert(line.c.clone())
                && (1..=128).contains(&line.network_name.len())
                && line
                    .network_name
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
        );
        let (issuer_revoked, leaf_revoked) = {
            let set = ctx.app.revocations.lock().unwrap();
            (
                v.issuers.iter().any(|i| set.is_revoked(i)),
                set.is_revoked(&c),
            )
        };
        ensure!(!issuer_revoked);
        if leaf_revoked {
            tracing::warn!("skipping revoked client {} in line report", c.device_id);
            continue;
        }
        let mut d = Device::register(ctx, c, line.c_chain)?;
        d.line = Some(line.network_name);
        d.save(ctx)?;
        registered.push(line.c);
    }
    refresh_vps(ctx)?;
    ctx.audit(
        AuditKind::Rekey,
        Some(&b.device_id),
        None,
        "Private lines reported",
    )?;
    Ok(registered)
}
