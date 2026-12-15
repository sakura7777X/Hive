//! The C side of a private line (D-12): a C talks only to its B. Every 30 s it sends its
//! signed heartbeat to the B, which forwards it to the desk and answers with what the C
//! needs (revocations, a renewed badge).

use std::sync::Arc;
use std::time::Duration;

use hive_proto::badge::BadgeChain;
use hive_proto::heartbeat::Heartbeat;
use hive_proto::net::{NetKind, NetworkAssignment};
use hive_proto::revocation::{Restore, RevocationNotice};
use hive_proto::signed::Signed;
use serde::{Deserialize, Serialize};

use crate::agent::Agent;

/// C → B, `POST /peer/v1/line/sync`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LineSyncRequest {
    pub hb: Signed<Heartbeat>,
    pub chain: BadgeChain,
    /// Revision of the private-line config this C runs.
    #[serde(default)]
    pub road_revision: Option<u64>,
}

/// B → C.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LineSyncResponse {
    pub revocations: Vec<RevocationNotice>,
    pub restores: Vec<Signed<Restore>>,
    /// A fresh badge chain when the old one is getting old.
    pub renewed: Option<BadgeChain>,
    /// The B's display name ("已连接到 …").
    pub manager_name: String,
    /// A newer private-line config with updated bootstrap peers.
    #[serde(default)]
    pub road: Option<NetworkAssignment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_offer: Option<crate::update::Offer>,
}

/// A C switched to a new line config and has not reached its B with it yet.
struct Switch {
    previous: NetworkAssignment,
    at: tokio::time::Instant,
}

/// After switching, a C that cannot reach its B for this long goes back to the previous
/// bootstrap peers.
const SWITCH_BACK_AFTER: Duration = Duration::from_secs(90);

/// The private-line config this C runs.
fn line_assignment(agent: &Agent) -> Option<NetworkAssignment> {
    agent
        .road
        .assignments()
        .into_iter()
        .find(|a| matches!(a.kind, NetKind::CLine { .. }))
}

/// A sync can only refresh bootstrap peers. Changing the secret here could strand the C.
fn acceptable_update(current: &NetworkAssignment, new: &NetworkAssignment) -> bool {
    new.revision > current.revision
        && *new
            == NetworkAssignment {
                peers: new.peers.clone(),
                revision: new.revision,
                ..current.clone()
            }
}

pub(crate) async fn request(
    agent: &Agent,
    metrics: hive_proto::heartbeat::Metrics,
) -> Option<(crate::identity::ManagerLink, LineSyncRequest)> {
    let id = agent.identity()?;
    let hb = agent.heartbeat(metrics).await?;
    Some((
        id.manager_link?,
        LineSyncRequest {
            hb: id.key.sign(&hb),
            chain: id.chain?,
            road_revision: line_assignment(agent).map(|a| a.revision),
        },
    ))
}

pub async fn run(agent: Arc<Agent>) {
    let mut sampler = crate::heartbeat::Sampler::new(&agent.paths.shelves);
    let mut tick = tokio::time::interval(Duration::from_secs(hive_proto::limits::HEARTBEAT_SECS));
    let mut switch: Option<Switch> = None;
    loop {
        tick.tick().await;
        let metrics = tokio::task::block_in_place(|| sampler.sample_for(&agent));
        let Some((link, req)) = request(&agent, metrics).await else {
            continue;
        };
        let Some(pc) = agent.peers() else { continue };
        let Ok(ip) = link.b_ip.parse() else { continue };
        let Some(me) = agent.identity().map(|i| i.device_id) else {
            continue;
        };
        match pc
            .line_post::<_, LineSyncResponse>(ip, link.b_port, "/peer/v1/line/sync", &req)
            .await
        {
            Ok(resp) => {
                switch = None; // whatever we run now reaches the B
                if let Some(new) = resp.road.clone()
                    && let Some(current) = line_assignment(&agent)
                    && acceptable_update(&current, &new)
                {
                    match agent.road.apply(me.as_str(), vec![new]).await {
                        Ok(_) => {
                            switch = Some(Switch {
                                previous: current,
                                at: tokio::time::Instant::now(),
                            })
                        }
                        Err(e) => tracing::warn!("new private-line config refused: {e}"),
                    }
                }
                apply(&agent, resp);
            }
            Err(e) => {
                tracing::info!("managing device unreachable: {e}");
                if let Some(s) = switch.take_if(|s| s.at.elapsed() >= SWITCH_BACK_AFTER) {
                    tracing::warn!(
                        "the new private-line config does not reach the B: switching back"
                    );
                    let _ = agent.road.apply(me.as_str(), vec![s.previous]).await;
                }
            }
        }
    }
}

pub(crate) fn apply(agent: &Agent, resp: LineSyncResponse) {
    if let Some(root) = agent.identity().and_then(|i| i.root) {
        let now = crate::now();
        let mut changed = false;
        if let Ok(mut set) = agent.revocations.write() {
            for n in &resp.revocations {
                changed |= set.add_notice(n, &root, now).unwrap_or(false);
            }
            for r in &resp.restores {
                changed |= set.add_restore(r, &root).unwrap_or(false);
            }
        }
        if changed {
            agent.save_revocations();
        }
    }
    if let Some(chain) = resp.renewed
        && let Some(mut id) = agent.identity()
    {
        let set = agent
            .revocations
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        if id.install_chain(chain, &set, crate::now()).is_ok() {
            agent.set_identity(id);
        }
    }
    let named = agent.store.kv_get("manager_name").ok().flatten().as_deref()
        == Some(resp.manager_name.as_str());
    let _ = agent.store.kv_set("manager_name", &resp.manager_name);
    if !named {
        crate::enroll::pin_manager(agent); // show B's name, not its id, in `hive devices`
    }
    if let Some(offer) = resp.update_offer {
        let _ = crate::update::accept(agent, offer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::net::{AssignmentPhase, BootstrapPeer, RelayData, RoadAuth};

    fn line(revision: u64) -> NetworkAssignment {
        NetworkAssignment {
            id: "cline:c7-ab12".into(),
            kind: NetKind::CLine {
                b: hive_proto::DeviceId::parse("b2-7f3a").unwrap(),
                c: hive_proto::DeviceId::parse("c7-ab12").unwrap(),
            },
            network_name: "hv-Line1".into(),
            auth: RoadAuth::Secret {
                network_secret: "original".into(),
            },
            ipv4: "10.89.3.2/29".into(),
            peers: vec![],
            listeners: vec![],
            relay_data: RelayData::Normal,
            private_mode: true,
            secure_mode: false,
            relay_network_whitelist: None,
            revision,
            phase: AssignmentPhase::Active,
            generation: 0,
        }
    }

    #[test]
    fn only_a_peer_refresh_of_the_same_line_is_accepted() {
        let current = line(1);
        let mut renewed = line(2);
        renewed.peers.push(BootstrapPeer {
            uri: "tcp://relay.invalid:11010".into(),
            public_key: None,
        });
        assert!(acceptable_update(&current, &renewed));
        assert!(!acceptable_update(&current, &line(1)), "not newer");
        assert!(!acceptable_update(&current, &line(0)));
        let mut other = renewed.clone();
        other.id = "cline:other".into();
        assert!(!acceptable_update(&current, &other));
        other = renewed.clone();
        other.kind = NetKind::Main;
        assert!(!acceptable_update(&current, &other));
        let mut other_net = renewed.clone();
        other_net.network_name = "hv-Elsewhere".into();
        assert!(!acceptable_update(&current, &other_net));
        let mut other_ip = renewed.clone();
        other_ip.ipv4 = "10.89.4.2/29".into();
        assert!(!acceptable_update(&current, &other_ip));
        let mut secret = renewed.clone();
        secret.auth = RoadAuth::Secret {
            network_secret: "abc".into(),
        };
        assert!(!acceptable_update(&current, &secret));
    }
}
