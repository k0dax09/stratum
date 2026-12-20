use serde::{Deserialize, Serialize};

/// Actions describe a typed operation that is safe to repeat.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    DeviceLabel { label: String },
    OsRelease {},
}

impl Action {
    pub fn validate(&self) -> bool {
        match self {
            Self::DeviceLabel { label } => {
                !label.trim().is_empty()
                    && label.len() <= 80
                    && !label.chars().any(char::is_control)
            }
            Self::OsRelease {} => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Failed => "failed",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub attempt: i64,
    pub outcome: Outcome,
    pub detail: String,
}

#[derive(Deserialize, Serialize)]
pub struct Assignment {
    pub id: i64,
    pub attempt: i64,
    pub lease_until: i64,
    pub action: Action,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
        }
    }
}
