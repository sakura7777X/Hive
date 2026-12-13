//! The permission matrix (plan §4.2/§4.3, unified in `docs/decisions.md` D-03).
//!
//! **The device being accessed decides**, using the caller's verified badge (role, id,
//! manager) and this table. Nothing here trusts what the caller *says* about itself.
//!
//! The table is code on purpose: it ships inside every binary, and a modified caller
//! cannot change what the target enforces. Changing it is a code change with tests.
//!
//! Outcomes:
//! - `Allow`       — go ahead.
//! - `NeedsGrant`  — only with a valid grant (授权凭条) signed by the target itself.
//! - `Deny`        — never (not even with a grant).

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::files::{FileOp, Folder};
use crate::ids::{DeviceId, Role};

/// What a request wants to do on the target device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Capability {
    /// Status, metrics, process list (只能看).
    #[serde(rename = "view")]
    View,
    /// Public shelf on X/A/B: list, get, put, delete own.
    #[serde(rename = "files.public")]
    FilesPublic,
    /// D depot: list, get, put, delete own.
    #[serde(rename = "files.depot")]
    FilesDepot,
    /// D depot: delete anyone's file.
    #[serde(rename = "files.depot.admin")]
    FilesDepotAdmin,
    /// The B–C exclusive folder on B, used by that C.
    #[serde(rename = "files.client")]
    FilesClient,
    /// C's inbox on C, used by its B.
    #[serde(rename = "files.inbox")]
    FilesInbox,
    /// Read anywhere on the file system (full access).
    #[serde(rename = "files.read")]
    FilesRead,
    /// Write/delete anywhere on the file system (full access).
    #[serde(rename = "files.write")]
    FilesWrite,
    /// Run a one-shot command.
    #[serde(rename = "exec")]
    Exec,
    /// Open an interactive terminal.
    #[serde(rename = "shell")]
    Shell,
    /// Manage the target's grants (owner's devices managing each other).
    #[serde(rename = "grants.manage")]
    GrantsManage,
    /// Submit a request / application to the target's inbox.
    #[serde(rename = "request")]
    Request,
    /// Tell the target to install a signed release.
    #[serde(rename = "update")]
    Update,
    /// Disconnect / reconnect the target from the road.
    #[serde(rename = "network")]
    Network,
}

impl Capability {
    pub const ALL: [Capability; 14] = [
        Capability::View,
        Capability::FilesPublic,
        Capability::FilesDepot,
        Capability::FilesDepotAdmin,
        Capability::FilesClient,
        Capability::FilesInbox,
        Capability::FilesRead,
        Capability::FilesWrite,
        Capability::Exec,
        Capability::Shell,
        Capability::GrantsManage,
        Capability::Request,
        Capability::Update,
        Capability::Network,
    ];

    /// Capabilities that may appear in a grant's scopes.
    pub fn grantable(self) -> bool {
        matches!(
            self,
            Capability::FilesPublic
                | Capability::FilesRead
                | Capability::FilesWrite
                | Capability::Exec
                | Capability::Shell
        )
    }

    /// Does holding `self` in a grant also cover `other`? (Shell implies Exec; write implies read.)
    pub fn covers(self, other: Capability) -> bool {
        self == other
            || matches!(
                (self, other),
                (Capability::Shell, Capability::Exec)
                    | (Capability::FilesWrite, Capability::FilesRead)
                    | (Capability::FilesRead, Capability::FilesPublic)
                    | (Capability::FilesWrite, Capability::FilesPublic)
            )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Capability::View => "view",
            Capability::FilesPublic => "files.public",
            Capability::FilesDepot => "files.depot",
            Capability::FilesDepotAdmin => "files.depot.admin",
            Capability::FilesClient => "files.client",
            Capability::FilesInbox => "files.inbox",
            Capability::FilesRead => "files.read",
            Capability::FilesWrite => "files.write",
            Capability::Exec => "exec",
            Capability::Shell => "shell",
            Capability::GrantsManage => "grants.manage",
            Capability::Request => "request",
            Capability::Update => "update",
            Capability::Network => "network",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Capability {
    type Err = crate::ProtoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Capability::ALL
            .into_iter()
            .find(|c| c.as_str() == s)
            .ok_or_else(|| crate::ProtoError::Invalid(format!("unknown capability {s}")))
    }
}

/// Result of a policy check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    NeedsGrant,
    Deny,
}

/// Settings that belong to the target device and change its policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSettings {
    /// Only meaningful on X devices: whether A/B may use the public shelf without a grant.
    /// Default `true` (the owner's original requirement); the owner can switch it off.
    pub x_public_open: bool,
}

impl Default for TargetSettings {
    fn default() -> Self {
        Self {
            x_public_open: true,
        }
    }
}

/// Everything the target needs to decide. Built from **verified** badges only.
#[derive(Clone, Copy, Debug)]
pub struct PolicyInput<'a> {
    pub caller_role: Role,
    pub caller_id: &'a DeviceId,
    /// For a C caller: its B (from its badge).
    pub caller_manager: Option<&'a DeviceId>,
    pub target_role: Role,
    pub target_id: &'a DeviceId,
    /// For a C target: its B (from its badge).
    pub target_manager: Option<&'a DeviceId>,
    pub cap: Capability,
    pub settings: TargetSettings,
}

/// The matrix. See the module docs and `docs/decisions.md` (D-03) for the prose version.
pub fn decide(i: &PolicyInput<'_>) -> Decision {
    use Capability as K;
    use Decision::{Allow, Deny, NeedsGrant};
    use Role::*;

    // A device never "calls itself" through the policy path; local actions are the owner's.
    if i.caller_id == i.target_id {
        return Deny;
    }

    let shelf = |role: Role| role.has_public_shelf();
    let public_on_x = if i.settings.x_public_open {
        Allow
    } else {
        NeedsGrant
    };

    match (i.caller_role, i.target_role) {
        // ---------- the owner (X): look, use shelves/depot, manage own devices' grants ----------
        (X, X) => match i.cap {
            K::View | K::FilesPublic | K::GrantsManage | K::Update => Allow,
            _ => Deny,
        },
        (X, A) | (X, B) => match i.cap {
            K::View | K::FilesPublic => Allow,
            _ => Deny,
        },
        (X, D) => match i.cap {
            K::View | K::FilesDepot => Allow,
            _ => Deny,
        },
        (X, C) | (X, S) => match i.cap {
            K::View => Allow,
            _ => Deny,
        },

        // ---------- chief agent (A) ----------
        (A, X) => match i.cap {
            K::View | K::Request | K::Network => Allow,
            K::FilesPublic => public_on_x,
            K::FilesRead | K::FilesWrite | K::Exec | K::Shell => NeedsGrant,
            _ => Deny,
        },
        (A, A) | (A, B) => match i.cap {
            K::View
            | K::FilesRead
            | K::FilesWrite
            | K::Exec
            | K::Shell
            | K::Request
            | K::Update
            | K::Network => Allow,
            K::FilesPublic if shelf(i.target_role) => Allow,
            K::FilesClient if i.target_role == B => Allow,
            _ => Deny,
        },
        (A, D) => match i.cap {
            K::View
            | K::FilesDepot
            | K::FilesDepotAdmin
            | K::FilesRead
            | K::FilesWrite
            | K::Exec
            | K::Shell
            | K::Update
            | K::Network => Allow,
            _ => Deny,
        },
        (A, S) => match i.cap {
            K::View
            | K::FilesRead
            | K::FilesWrite
            | K::Exec
            | K::Shell
            | K::Update
            | K::Network => Allow,
            _ => Deny,
        },
        // A never touches a C directly ("C has exactly one boss"); it can only look.
        (A, C) => match i.cap {
            K::View => Allow,
            _ => Deny,
        },

        // ---------- standard agent (B) ----------
        (B, X) => match i.cap {
            K::View | K::Request => Allow,
            K::FilesPublic => public_on_x,
            K::FilesRead | K::FilesWrite | K::Exec | K::Shell => NeedsGrant,
            _ => Deny,
        },
        (B, A) | (B, B) => match i.cap {
            K::View | K::FilesPublic | K::Request => Allow,
            K::FilesRead | K::FilesWrite | K::Exec | K::Shell => NeedsGrant,
            _ => Deny,
        },
        (B, C) => {
            if i.target_manager == Some(i.caller_id) {
                match i.cap {
                    K::View
                    | K::FilesInbox
                    | K::FilesRead
                    | K::FilesWrite
                    | K::Exec
                    | K::Shell
                    | K::Update
                    | K::Network => Allow,
                    _ => Deny,
                }
            } else {
                Deny
            }
        }
        (B, D) => match i.cap {
            K::View | K::FilesDepot => Allow,
            _ => Deny,
        },
        (B, S) => match i.cap {
            K::View => Allow,
            _ => Deny,
        },

        // ---------- untrusted cloud computer (C): only its own B, only folder + requests ----------
        (C, B) => {
            if i.caller_manager == Some(i.target_id) {
                match i.cap {
                    K::FilesClient | K::Request => Allow,
                    _ => Deny,
                }
            } else {
                Deny
            }
        }
        (C, _) => Deny,

        // ---------- depot (D) and facility (S) never command anyone ----------
        (D, _) | (S, _) => Deny,
    }
}

/// Which capability a file operation needs on the target.
///
/// `caller_is_owner_of_file` matters only for deletes in the depot: deleting someone
/// else's depot file needs [`Capability::FilesDepotAdmin`].
pub fn files_capability(
    folder: &Folder,
    op: FileOp,
    caller_id: &DeviceId,
    caller_is_owner_of_file: bool,
) -> Capability {
    match folder {
        Folder::Public => Capability::FilesPublic,
        Folder::Depot => {
            if op == FileOp::Delete && !caller_is_owner_of_file {
                Capability::FilesDepotAdmin
            } else {
                Capability::FilesDepot
            }
        }
        Folder::Client { c } if c == caller_id => Capability::FilesClient,
        Folder::Inbox => Capability::FilesInbox,
        Folder::Client { .. } | Folder::Path => match op {
            FileOp::List | FileOp::Get => Capability::FilesRead,
            FileOp::Put | FileOp::Delete => Capability::FilesWrite,
        },
    }
}

/// Which folders exist on a device of this role.
pub fn folder_exists_on(folder: &Folder, target_role: Role) -> bool {
    match folder {
        Folder::Public => target_role.has_public_shelf(),
        Folder::Depot => target_role == Role::D,
        Folder::Client { .. } => target_role == Role::B,
        Folder::Inbox => target_role == Role::C,
        Folder::Path => true,
    }
}

/// Deleting within a shelf-like folder: may `caller` remove a file put there by `owner`?
/// (Public, Depot, Client folders: only your own; the C inbox: its B may delete anything.)
pub fn may_delete_entry(
    folder: &Folder,
    caller_is_owner_of_file: bool,
    cap_used: Capability,
) -> bool {
    match folder {
        Folder::Inbox => true,
        Folder::Path => true,
        Folder::Depot if cap_used == Capability::FilesDepotAdmin => true,
        _ => caller_is_owner_of_file,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Capability as K;
    use Decision::*;
    use Role::*;

    fn id(s: &str) -> DeviceId {
        DeviceId::parse(s).unwrap()
    }

    /// Check one (caller, target) cell over every capability.
    /// `allow` and `grant` list the capabilities expected to be Allow / NeedsGrant; the rest Deny.
    fn cell(
        caller: Role,
        target: Role,
        caller_mgr: Option<&str>,
        target_mgr: Option<&str>,
        settings: TargetSettings,
        allow: &[Capability],
        grant: &[Capability],
    ) {
        let cid = id("caller-01");
        let tid = id("target-01");
        let cm = caller_mgr.map(id);
        let tm = target_mgr.map(id);
        for cap in Capability::ALL {
            let got = decide(&PolicyInput {
                caller_role: caller,
                caller_id: &cid,
                caller_manager: cm.as_ref(),
                target_role: target,
                target_id: &tid,
                target_manager: tm.as_ref(),
                cap,
                settings,
            });
            let want = if allow.contains(&cap) {
                Allow
            } else if grant.contains(&cap) {
                NeedsGrant
            } else {
                Deny
            };
            assert_eq!(
                got, want,
                "{caller}->{target} {cap} (cm={caller_mgr:?} tm={target_mgr:?})"
            );
        }
    }

    const OPEN: TargetSettings = TargetSettings {
        x_public_open: true,
    };
    const CLOSED: TargetSettings = TargetSettings {
        x_public_open: false,
    };
    const FULL: [Capability; 4] = [K::FilesRead, K::FilesWrite, K::Exec, K::Shell];

    #[test]
    fn row_x() {
        cell(
            X,
            X,
            None,
            None,
            OPEN,
            &[K::View, K::FilesPublic, K::GrantsManage, K::Update],
            &[],
        );
        cell(X, A, None, None, OPEN, &[K::View, K::FilesPublic], &[]);
        cell(X, B, None, None, OPEN, &[K::View, K::FilesPublic], &[]);
        cell(X, C, None, Some("target-mgr"), OPEN, &[K::View], &[]);
        cell(X, D, None, None, OPEN, &[K::View, K::FilesDepot], &[]);
        cell(X, S, None, None, OPEN, &[K::View], &[]);
    }

    #[test]
    fn row_a() {
        cell(
            A,
            X,
            None,
            None,
            OPEN,
            &[K::View, K::Request, K::Network, K::FilesPublic],
            &FULL,
        );
        cell(
            A,
            X,
            None,
            None,
            CLOSED,
            &[K::View, K::Request, K::Network],
            &[
                K::FilesPublic,
                K::FilesRead,
                K::FilesWrite,
                K::Exec,
                K::Shell,
            ],
        );
        let ab = [
            K::View,
            K::FilesRead,
            K::FilesWrite,
            K::Exec,
            K::Shell,
            K::Request,
            K::Update,
            K::Network,
            K::FilesPublic,
        ];
        cell(A, A, None, None, OPEN, &ab, &[]);
        let mut b = ab.to_vec();
        b.push(K::FilesClient);
        cell(A, B, None, None, OPEN, &b, &[]);
        cell(A, C, None, Some("someone-b"), OPEN, &[K::View], &[]);
        cell(
            A,
            D,
            None,
            None,
            OPEN,
            &[
                K::View,
                K::FilesDepot,
                K::FilesDepotAdmin,
                K::FilesRead,
                K::FilesWrite,
                K::Exec,
                K::Shell,
                K::Update,
                K::Network,
            ],
            &[],
        );
        cell(
            A,
            S,
            None,
            None,
            OPEN,
            &[
                K::View,
                K::FilesRead,
                K::FilesWrite,
                K::Exec,
                K::Shell,
                K::Update,
                K::Network,
            ],
            &[],
        );
    }

    #[test]
    fn row_b() {
        cell(
            B,
            X,
            None,
            None,
            OPEN,
            &[K::View, K::Request, K::FilesPublic],
            &FULL,
        );
        cell(
            B,
            X,
            None,
            None,
            CLOSED,
            &[K::View, K::Request],
            &[
                K::FilesPublic,
                K::FilesRead,
                K::FilesWrite,
                K::Exec,
                K::Shell,
            ],
        );
        cell(
            B,
            A,
            None,
            None,
            OPEN,
            &[K::View, K::FilesPublic, K::Request],
            &FULL,
        );
        cell(
            B,
            B,
            None,
            None,
            OPEN,
            &[K::View, K::FilesPublic, K::Request],
            &FULL,
        );
        // own C: full control; someone else's C: nothing
        cell(
            B,
            C,
            None,
            Some("caller-01"),
            OPEN,
            &[
                K::View,
                K::FilesInbox,
                K::FilesRead,
                K::FilesWrite,
                K::Exec,
                K::Shell,
                K::Update,
                K::Network,
            ],
            &[],
        );
        cell(B, C, None, Some("other-b-01"), OPEN, &[], &[]);
        cell(B, D, None, None, OPEN, &[K::View, K::FilesDepot], &[]);
        cell(B, S, None, None, OPEN, &[K::View], &[]);
    }

    #[test]
    fn row_c() {
        // only its own B, only the client folder and requests
        cell(
            C,
            B,
            Some("target-01"),
            None,
            OPEN,
            &[K::FilesClient, K::Request],
            &[],
        );
        cell(C, B, Some("other-b-01"), None, OPEN, &[], &[]);
        for t in [X, A, C, D, S] {
            cell(C, t, Some("target-01"), None, OPEN, &[], &[]);
        }
    }

    #[test]
    fn rows_d_s_never_command() {
        for caller in [D, S] {
            for t in Role::ALL {
                let tm = (t == C).then_some("caller-01");
                cell(caller, t, None, tm, OPEN, &[], &[]);
            }
        }
    }

    #[test]
    fn calling_yourself_is_denied() {
        let me = id("same-01");
        for cap in Capability::ALL {
            assert_eq!(
                decide(&PolicyInput {
                    caller_role: A,
                    caller_id: &me,
                    caller_manager: None,
                    target_role: A,
                    target_id: &me,
                    target_manager: None,
                    cap,
                    settings: OPEN,
                }),
                Deny
            );
        }
    }

    #[test]
    fn grant_coverage() {
        assert!(K::Shell.covers(K::Exec));
        assert!(K::FilesWrite.covers(K::FilesRead));
        assert!(!K::Exec.covers(K::Shell));
        assert!(!K::FilesRead.covers(K::FilesWrite));
        for c in Capability::ALL {
            assert!(c.covers(c));
        }
        let grantable: Vec<_> = Capability::ALL
            .into_iter()
            .filter(|c| c.grantable())
            .collect();
        assert_eq!(
            grantable,
            vec![
                K::FilesPublic,
                K::FilesRead,
                K::FilesWrite,
                K::Exec,
                K::Shell
            ]
        );
    }

    #[test]
    fn file_capability_mapping() {
        let me = id("c7-0001");
        let other = id("c8-0001");
        assert_eq!(
            files_capability(&Folder::Public, FileOp::Put, &me, true),
            K::FilesPublic
        );
        assert_eq!(
            files_capability(&Folder::Depot, FileOp::Delete, &me, true),
            K::FilesDepot
        );
        assert_eq!(
            files_capability(&Folder::Depot, FileOp::Delete, &me, false),
            K::FilesDepotAdmin
        );
        assert_eq!(
            files_capability(&Folder::Client { c: me.clone() }, FileOp::Get, &me, false),
            K::FilesClient
        );
        assert_eq!(
            files_capability(&Folder::Client { c: other }, FileOp::Get, &me, false),
            K::FilesRead
        );
        assert_eq!(
            files_capability(&Folder::Inbox, FileOp::Delete, &me, false),
            K::FilesInbox
        );
        assert_eq!(
            files_capability(&Folder::Path, FileOp::List, &me, false),
            K::FilesRead
        );
        assert_eq!(
            files_capability(&Folder::Path, FileOp::Put, &me, false),
            K::FilesWrite
        );

        assert!(folder_exists_on(&Folder::Public, X));
        assert!(!folder_exists_on(&Folder::Public, D));
        assert!(folder_exists_on(&Folder::Depot, D));
        assert!(!folder_exists_on(&Folder::Inbox, B));

        assert!(!may_delete_entry(&Folder::Public, false, K::FilesPublic));
        assert!(may_delete_entry(&Folder::Public, true, K::FilesPublic));
        assert!(may_delete_entry(&Folder::Depot, false, K::FilesDepotAdmin));
        assert!(may_delete_entry(&Folder::Inbox, false, K::FilesInbox));
    }
}
