//! Shared exact lab-only service operation wire types; never a repeatable Action.
use crate::module_bundle::decode_hex;
use serde::{Deserialize, Deserializer, Serialize};

// Nullable is not optional on this exact wire: require the field even when null.
fn present_option<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(d)
}

pub(crate) const UNIT: &str = "stratum-service-control-fixture.service";
pub(crate) const LEASE_SECONDS: i64 = 90;

pub(crate) fn id_valid(id: &str) -> bool {
    decode_hex::<16>(id).is_some_and(|v| v != [0; 16])
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verb {
    Start,
    Stop,
    Restart,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Active,
    Inactive,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub boot: String,
    pub state: State,
    #[serde(deserialize_with = "present_option")]
    pub invocation: Option<String>,
    pub changed: u64,
}
impl Observation {
    pub(crate) fn valid(&self) -> bool {
        id_valid(&self.boot)
            && self.changed > 0
            && self.invocation.as_deref().is_none_or(id_valid)
            && (self.state == State::Inactive || self.invocation.is_some())
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub unit: String,
    pub verb: Verb,
    pub before: Observation,
}
impl Command {
    pub(crate) fn valid(&self) -> bool {
        self.unit == UNIT
            && self.before.valid()
            && (self.verb != Verb::Restart || self.before.state == State::Active)
    }
    pub(crate) fn confirms(&self, after: &Observation) -> bool {
        if !after.valid() {
            return false;
        }
        if matches!(
            (self.verb, self.before.state),
            (Verb::Start, State::Active) | (Verb::Stop, State::Inactive)
        ) {
            return *after == self.before;
        }
        after.boot == self.before.boot
            && after.changed > self.before.changed
            && match self.verb {
                Verb::Start | Verb::Restart => {
                    after.state == State::Active && after.invocation != self.before.invocation
                }
                Verb::Stop => after.state == State::Inactive,
            }
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Denial {
    PolicyDenied,
    StalePrecondition,
    InvalidPrecondition,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Report {
    Applied { after: Observation },
    Denied { reason: Denial },
    Uncertain,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Fence {
    EpochClosed,
    CredentialInactive,
    LeaseExpired,
    ClockRegressed,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Receipt {
    Agent { report: Report },
    Fence { reason: Fence },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Queued,
    Issued,
    Applied,
    Denied,
    Uncertain,
}
impl Phase {
    pub(crate) fn token(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Issued => "issued",
            Self::Applied => "applied",
            Self::Denied => "denied",
            Self::Uncertain => "uncertain",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issue {
    pub issued_at: i64,
    pub deadline: i64,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Terminal {
    pub at: i64,
    pub receipt: Receipt,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptInput {
    pub id: String,
    pub epoch: String,
    pub issued_at: i64,
    pub deadline: i64,
    pub report: Report,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AssignmentWire {
    pub id: String,
    pub epoch: String,
    pub device: String,
    pub group: String,
    pub command: Command,
    pub issued_at: i64,
    pub deadline: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
}
impl AssignmentWire {
    pub(crate) fn unsigned_lease(&self) -> Result<stratum_service_lease::Lease, &'static str> {
        if !self.command.valid() {
            return Err("invalid_lease_command");
        }
        let verb = match self.command.verb {
            Verb::Start => "start",
            Verb::Stop => "stop",
            Verb::Restart => "restart",
        };
        let b = &self.command.before;
        let state = match b.state {
            State::Active => "active",
            State::Inactive => "inactive",
        };
        let lease = stratum_service_lease::Lease {
            id: self.id.clone(),
            epoch: self.epoch.clone(),
            device: self.device.clone(),
            group: self.group.clone(),
            verb: verb.into(),
            boot: b.boot.clone(),
            state: state.into(),
            invocation: b.invocation.clone().unwrap_or_else(|| "-".into()),
            changed: b.changed,
            issued_at: self.issued_at,
            deadline: self.deadline,
        };
        if !lease.valid() {
            return Err("invalid_lease_binding");
        }
        Ok(lease)
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordView {
    pub id: String,
    pub epoch: String,
    pub device: String,
    pub group: String,
    pub command: Command,
    pub created_at: i64,
    pub phase: Phase,
    #[serde(deserialize_with = "present_option")]
    pub issue: Option<Issue>,
    #[serde(deserialize_with = "present_option")]
    pub terminal: Option<Terminal>,
}
