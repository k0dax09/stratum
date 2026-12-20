use serde::{Deserialize, Serialize};

/// Actions describe a typed operation that is safe to repeat.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    DeviceLabel { label: String },
    OsRelease {},
    Inventory {},
    PackageCheck { package: String },
    PackageListCheck { packages: Vec<String> },
    PackageListInstall { packages: Vec<String> },
}

impl Action {
    pub fn validate(&self) -> bool {
        match self {
            Self::DeviceLabel { label } => {
                !label.trim().is_empty()
                    && label.len() <= 80
                    && !label.chars().any(char::is_control)
            }
            Self::OsRelease {} | Self::Inventory {} => true,
            Self::PackageCheck { package } => valid_package(package),
            Self::PackageListCheck { packages } | Self::PackageListInstall { packages } => {
                !packages.is_empty()
                    && packages.len() <= MAX_PACKAGES
                    && packages.iter().all(|name| valid_package(name))
                    && packages
                        .iter()
                        .enumerate()
                        .all(|(index, name)| !packages[..index].contains(name))
            }
        }
    }
}

pub const MAX_PACKAGES: usize = 8;

pub fn valid_package(name: &str) -> bool {
    name.len() <= 128
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@._+-".contains(&byte))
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
