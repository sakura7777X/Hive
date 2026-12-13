use crate::{db::json, now, roster::Device, state::Ctx};
use anyhow::Result;
use hive_proto::{
    DeviceId, Role,
    ui::UiEvent,
    ws::{Notification, NotifyLevel, ServerFrame},
};
use rusqlite::params;
use std::time::Duration;

impl Ctx<'_> {
    pub fn notify(
        &mut self,
        kind: &'static str,
        title: &str,
        device: Option<&DeviceId>,
        level: NotifyLevel,
    ) -> Result<()> {
        self.db
            .execute("INSERT INTO notifications DEFAULT VALUES", [])?;
        let id = self.db.last_insert_rowid() as u64;
        let notification = Notification {
            id,
            at: now(),
            level,
            title: title.into(),
            body: String::new(),
            device: device.cloned(),
            kind: kind.into(),
        };
        self.db.execute(
            "UPDATE notifications SET doc=? WHERE id=?",
            params![json(&notification)?, id],
        )?;
        self.db
            .execute("DELETE FROM notifications WHERE id<=? - 500", [id])?;
        for d in Device::all(self.db)? {
            if d.badge.role == Role::X && d.main() && !d.revoked {
                self.send(
                    d.id(),
                    ServerFrame::Notify {
                        notification: notification.clone(),
                    },
                );
            }
        }
        self.event(UiEvent::Notification { notification });
        if level != NotifyLevel::Info
            && let Some(t) = self.app.config.telegram.clone()
        {
            let text = title.to_owned();
            self.after(move |_| {
                tokio::spawn(async move {
                    let Ok(token) = std::env::var(t.bot_token_env) else {
                        return;
                    };
                    let Ok(client) = reqwest::Client::builder()
                        .timeout(Duration::from_secs(10))
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                    else {
                        return;
                    };
                    let result = client
                        .post(format!("https://api.telegram.org/bot{token}/sendMessage"))
                        .json(&serde_json::json!({"chat_id":t.chat_id,"text":text}))
                        .send()
                        .await;
                    if !result.is_ok_and(|r| r.status().is_success()) {
                        tracing::warn!("notification delivery failed");
                    }
                });
            });
        }
        Ok(())
    }
}
