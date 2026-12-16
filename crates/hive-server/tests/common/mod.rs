use super::RoadAdmin;
use anyhow::Result;
use futures::future::BoxFuture;
use hive_et::cli::CredentialRequest;
use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::Notify;

#[derive(Default)]
pub struct MockRoadAdmin(
    pub Mutex<HashMap<String, CredentialRequest>>,
    pub MockIssuer,
);

#[derive(Default)]
pub struct MockIssuer {
    pub generation: AtomicU64,
    pub issued: Mutex<Vec<u64>>,
    pub pause: Mutex<Option<std::sync::Arc<Notify>>>,
    pub started: Notify,
    /// Refuse the next issue (an RPC failure).
    pub fail_next: std::sync::atomic::AtomicBool,
}
impl RoadAdmin for MockRoadAdmin {
    fn issue(&self, card: CredentialRequest) -> BoxFuture<'_, Result<String>> {
        if self.1.fail_next.swap(false, Ordering::SeqCst) {
            return Box::pin(async { anyhow::bail!("road RPC failed") });
        }
        self.0
            .lock()
            .unwrap()
            .insert(card.credential_id.clone(), card);
        self.1
            .issued
            .lock()
            .unwrap()
            .push(self.1.generation.load(Ordering::SeqCst));
        let pause = self.1.pause.lock().unwrap().take();
        Box::pin(async move {
            if let Some(pause) = pause {
                self.1.started.notify_one();
                pause.notified().await;
            }
            Ok(hive_crypto::rand::random_secret_b64())
        })
    }
    fn revoke(&self, id: String) -> BoxFuture<'_, Result<()>> {
        self.0.lock().unwrap().remove(&id);
        Box::pin(async { Ok(()) })
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async { Ok(self.0.lock().unwrap().keys().cloned().collect()) })
    }
}
