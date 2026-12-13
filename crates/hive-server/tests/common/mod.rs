use super::RoadAdmin;
use anyhow::Result;
use futures::future::BoxFuture;

#[derive(Default)]
pub struct MockRoadAdmin(pub std::sync::Mutex<std::collections::HashMap<String, (u64, bool)>>);
impl RoadAdmin for MockRoadAdmin {
    fn issue(&self, id: String, ttl: u64, relay: bool) -> BoxFuture<'_, Result<String>> {
        self.0.lock().unwrap().insert(id, (ttl, relay));
        Box::pin(async { Ok(hive_crypto::rand::random_secret_b64()) })
    }
    fn revoke(&self, id: String) -> BoxFuture<'_, Result<()>> {
        self.0.lock().unwrap().remove(&id);
        Box::pin(async { Ok(()) })
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async { Ok(self.0.lock().unwrap().keys().cloned().collect()) })
    }
}
