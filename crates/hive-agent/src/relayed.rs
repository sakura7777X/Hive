//! Commands that arrive through the front desk: run once, and get their answer through.
//!
//! The desk keeps a letter until it is answered and delivers it again on every reconnect.
//! While this process lives, this list tells a second delivery apart: a command still
//! running answers when it is done, a finished one gets the same answer again. After a
//! restart the list is empty; then [`crate::store::Store::command_starts`] refuses to run
//! the command a second time.

use std::collections::VecDeque;
use std::sync::Mutex;

use hive_proto::envelope::Reply;
use hive_proto::{Nonce, Signed};

/// Enough for a reconnect; the desk gives up on an unanswered command by itself.
const KEEP: usize = 64;

/// Oldest first; `None` = still running.
#[derive(Default)]
pub struct Relayed(Mutex<VecDeque<(Nonce, Option<Signed<Reply>>)>>);

pub enum Seen {
    New,
    Running,
    Done(Box<Signed<Reply>>),
}

impl Relayed {
    /// A letter with a command was delivered. `New` also notes it as running.
    pub fn delivered(&self, id: &Nonce) -> Seen {
        let mut list = self.0.lock().unwrap();
        if let Some((_, answer)) = list.iter().find(|(i, _)| i == id) {
            return match answer {
                None => Seen::Running,
                Some(r) => Seen::Done(Box::new(r.clone())),
            };
        }
        if list.len() >= KEEP
            && let Some(old) = list.iter().position(|(_, a)| a.is_some())
        {
            list.remove(old);
        }
        list.push_back((id.clone(), None));
        Seen::New
    }

    /// What a restart does.
    #[cfg(test)]
    pub fn forget(&self) {
        self.0.lock().unwrap().clear();
    }

    pub fn answered(&self, id: &Nonce, reply: &Signed<Reply>) {
        if let Some((_, answer)) = self.0.lock().unwrap().iter_mut().find(|(i, _)| i == id) {
            *answer = Some(reply.clone());
        }
    }
}
