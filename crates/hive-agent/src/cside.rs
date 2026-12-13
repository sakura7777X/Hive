//! The C side of a private line (D-12): a C talks only to its B. Every 30 s it sends its
//! signed heartbeat to the B, which forwards it to the desk and answers with what the C
//! needs (revocations, a renewed badge).

use std::sync::Arc;
use std::time::Duration;

use hive_proto::badge::BadgeChain;
use hive_proto::heartbeat::Heartbeat;
use hive_proto::revocation::{Restore, RevocationNotice};
use hive_proto::signed::Signed;
use serde::{Deserialize, Serialize};

use crate::agent::Agent;

/// C → B, `POST /peer/v1/line/sync`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LineSyncRequest {
    pub hb: Signed<Heartbeat>,
    pub chain: BadgeChain,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_offer: Option<crate::update::Offer>,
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
        },
    ))
}

pub async fn run(agent: Arc<Agent>) {
    let mut sampler = crate::heartbeat::Sampler::new(&agent.paths.shelves);
    let mut tick = tokio::time::interval(Duration::from_secs(hive_proto::limits::HEARTBEAT_SECS));
    loop {
        tick.tick().await;
        let metrics = tokio::task::block_in_place(|| sampler.sample_for(&agent));
        let Some((link, req)) = request(&agent, metrics).await else {
            continue;
        };
        let Some(pc) = agent.peers() else { continue };
        let Ok(ip) = link.b_ip.parse() else { continue };
        match pc
            .line_post::<_, LineSyncResponse>(ip, link.b_port, "/peer/v1/line/sync", &req)
            .await
        {
            Ok(resp) => apply(&agent, resp),
            Err(e) => tracing::info!("managing device unreachable: {e}"),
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
    let _ = agent.store.kv_set("manager_name", &resp.manager_name);
    if let Some(offer) = resp.update_offer {
        let _ = crate::update::accept(agent, offer);
    }
}
