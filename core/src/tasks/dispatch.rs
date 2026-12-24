//! Canonical request and cancellation decisions shared by every storage adapter.
//! This layer owns neither HTTP status codes nor database connections.
use crate::contract::Action;
use crate::identity::valid_id;
use serde::{Deserialize, Serialize};

#[derive(Debug)]
pub(crate) enum DispatchError {
    InvalidGroupOrAction,
    InvalidExpectedDevices,
    ExactSnapshotTarget,
    GroupSnapshotTargets,
    Serialize(serde_json::Error),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DispatchInput {
    pub(crate) group: String,
    pub(crate) action: Action,
    pub(crate) expected_devices: Option<Vec<String>>,
}

pub(crate) struct DispatchRequest {
    pub(crate) input: DispatchInput,
    pub(crate) canonical_action: String,
    pub(crate) artifact_retry_required: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DispatchResult {
    pub(crate) batch_id: i64,
    pub(crate) task_ids: Vec<i64>,
}

// V1 terminal states remain wire-compatible. Attempt zero is reserved for
// server cancellation: an agent report always has a positive attempt.
pub(crate) const CANCELLED_DETAIL: &str = "cancelled before first claim";
pub(crate) const CANCEL_CONFLICT: &str = "batch has already issued tasks; cannot cancel atomically";

pub(crate) struct CancelTask {
    pub(crate) id: i64,
    pub(crate) status: String,
    pub(crate) attempt: i64,
    pub(crate) lease_until: Option<i64>,
    pub(crate) detail: Option<String>,
}

pub(crate) enum CancelState {
    Ready,
    AlreadyCancelled,
    Conflict,
}

pub(crate) fn cancel_state(tasks: &[CancelTask]) -> CancelState {
    if tasks.is_empty() {
        return CancelState::Conflict;
    }
    if tasks.iter().all(|task| {
        task.status == "queued"
            && task.attempt == 0
            && task.lease_until.is_none()
            && task.detail.is_none()
    }) {
        CancelState::Ready
    } else if tasks.iter().all(|task| {
        task.status == "failed"
            && task.attempt == 0
            && task.lease_until.is_none()
            && task.detail.as_deref() == Some(CANCELLED_DETAIL)
    }) {
        CancelState::AlreadyCancelled
    } else {
        CancelState::Conflict
    }
}

impl DispatchRequest {
    pub(crate) fn new(mut input: DispatchInput) -> Result<Self, DispatchError> {
        if !valid_id(&input.group) || !input.action.validate() {
            return Err(DispatchError::InvalidGroupOrAction);
        }
        let expected = if let Some(mut ids) = input.expected_devices.take() {
            ids.sort_unstable();
            if ids.is_empty()
                || ids.iter().any(|id| !valid_id(id))
                || ids.windows(2).any(|pair| pair[0] == pair[1])
            {
                return Err(DispatchError::InvalidExpectedDevices);
            }
            Some(ids)
        } else {
            None
        };
        // The current exact-update action carries one snapshot receipt.
        // A group-wide dispatch must not reuse it across multiple devices.
        if matches!(&input.action, Action::PackageUpdateExact { .. })
            && !matches!(expected.as_ref(), Some(ids) if ids.len() == 1)
        {
            return Err(DispatchError::ExactSnapshotTarget);
        }
        if let Action::PackageUpdateGroupExact { update } = &mut input.action {
            // Include one receipt per frozen target, and serialize a canonical
            // order so equivalent retries retain the original batch.
            update
                .targets
                .sort_unstable_by(|a, b| a.device_id.cmp(&b.device_id));
            let targets: Vec<_> = update.targets.iter().map(|t| t.device_id.clone()).collect();
            if expected.as_ref() != Some(&targets) {
                return Err(DispatchError::GroupSnapshotTargets);
            }
        }
        let action = serde_json::to_string(&input.action).map_err(DispatchError::Serialize)?;
        input.expected_devices = expected;
        Ok(Self {
            input,
            canonical_action: action,
            artifact_retry_required: false,
        })
    }
}

#[cfg(test)]
mod dispatch_domain_contract {
    use super::*;
    use crate::contract::{PackageGroupUpdatePin, PackageUpdatePin, SnapshotTarget};

    fn group_action(reverse: bool) -> Action {
        let mut targets = vec![
            SnapshotTarget {
                device_id: "z".into(),
                snapshot_id: "ab".repeat(16),
            },
            SnapshotTarget {
                device_id: "a".into(),
                snapshot_id: "cd".repeat(16),
            },
        ];
        if reverse {
            targets.reverse();
        }
        Action::PackageUpdateGroupExact {
            update: PackageGroupUpdatePin {
                name: "bash".into(),
                from_version: "1.0".into(),
                version: "2.0".into(),
                targets,
            },
        }
    }

    fn request(action: Action, ids: Option<Vec<&str>>) -> Result<DispatchRequest, DispatchError> {
        DispatchRequest::new(DispatchInput {
            group: "lab".into(),
            action,
            expected_devices: ids.map(|ids| ids.into_iter().map(str::to_owned).collect()),
        })
    }

    #[test]
    fn canonical_dispatch_is_roster_order_independent_and_refuses_ambiguous_targets() {
        let first = request(group_action(false), Some(vec!["z", "a"])).unwrap();
        let second = request(group_action(true), Some(vec!["a", "z"])).unwrap();
        assert_eq!(first.canonical_action, second.canonical_action);
        assert_eq!(
            first.input.expected_devices,
            Some(vec!["a".into(), "z".into()])
        );
        assert_eq!(first.input.action, second.input.action);
        assert!(!first.artifact_retry_required);
        for ids in [
            vec![],
            vec!["a", "a"],
            vec!["bad/id"],
            vec!["a"],
            vec!["a", "other"],
        ] {
            assert!(request(group_action(false), Some(ids)).is_err());
        }
        assert!(request(group_action(false), None).is_err());
        let action = Action::PackageUpdateExact {
            update: PackageUpdatePin {
                name: "bash".into(),
                from_version: "1.0".into(),
                version: "2.0".into(),
                snapshot_id: "ab".repeat(16),
            },
        };
        assert!(request(action.clone(), None).is_err());
        assert!(request(action.clone(), Some(vec!["a", "z"])).is_err());
        assert!(request(action, Some(vec!["a"])).is_ok());
    }

    #[test]
    fn cancellation_accepts_only_uniform_unissued_or_exact_cancelled_batches() {
        let queued = || CancelTask {
            id: 1,
            status: "queued".into(),
            attempt: 0,
            lease_until: None,
            detail: None,
        };
        let cancelled = || CancelTask {
            id: 2,
            status: "failed".into(),
            attempt: 0,
            lease_until: None,
            detail: Some(CANCELLED_DETAIL.into()),
        };
        assert!(matches!(
            cancel_state(&[queued(), queued()]),
            CancelState::Ready
        ));
        assert!(matches!(
            cancel_state(&[cancelled(), cancelled()]),
            CancelState::AlreadyCancelled
        ));
        assert!(matches!(
            cancel_state(&[queued(), cancelled()]),
            CancelState::Conflict
        ));
        assert!(matches!(cancel_state(&[]), CancelState::Conflict));
        let mut invalid = queued();
        invalid.attempt = 1;
        assert!(matches!(cancel_state(&[invalid]), CancelState::Conflict));
    }
}
