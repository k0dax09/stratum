//! Serialization and verification of signed automation source and typed receipts. No execution.
use crate::module_bundle::{self, RuntimeKind, MAX_SCRIPT};
use serde::{Deserialize, Serialize};
use stratum_module_sdk::{Envelope, SCHEMA};
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptRelease {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) engine: String,
    pub(crate) schema: String,
    pub(crate) publisher: String,
    pub(crate) author: String,
    pub(crate) license: String,
    pub(crate) permissions: Vec<String>,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedScript {
    pub(crate) script: ScriptRelease,
    pub(crate) signature: String,
}
pub(crate) fn kind(engine: &str) -> Option<RuntimeKind> {
    match engine {
        "bash" => Some(RuntimeKind::Bash),
        "lua54" => Some(RuntimeKind::Lua54),
        _ => None,
    }
}
pub(crate) fn signing_bytes(script: &ScriptRelease) -> Vec<u8> {
    let mut bytes = b"STRATUM-SCRIPT-RELEASE-V1\0".to_vec();
    bytes.extend(serde_json::to_vec(script).expect("serializable script"));
    bytes
}
pub(crate) fn valid_shape(signed: &SignedScript) -> bool {
    let s = &signed.script;
    module_bundle::valid_id(&s.id)
        && !matches!(s.id.as_str(), "os_release" | "os-release")
        && module_bundle::valid_version(&s.version)
        && kind(&s.engine).is_some()
        && matches!(s.schema.as_str(), "ping" | "package_assess")
        && module_bundle::valid_id(&s.publisher)
        && module_bundle::valid_author(&s.author)
        && module_bundle::valid_version(&s.license)
        && s.permissions.is_empty()
        && (1..=MAX_SCRIPT as u64).contains(&s.size)
        && module_bundle::decode_hex::<32>(&s.sha256).is_some_and(|d| d != [0; 32])
        && module_bundle::decode_hex::<64>(&signed.signature).is_some()
}
pub(crate) fn verify_metadata(
    signed: &SignedScript,
    publisher: &str,
    key: &[u8; 32],
) -> Result<(), &'static str> {
    if !valid_shape(signed) || signed.script.publisher != publisher || key == &[0; 32] {
        return Err("invalid script metadata");
    }
    let signature =
        module_bundle::decode_hex::<64>(&signed.signature).ok_or("invalid script signature")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signing_bytes(&signed.script), &signature)
        .map_err(|_| "invalid script signature")
}
pub(crate) fn verify(
    signed: &SignedScript,
    publisher: &str,
    key: &[u8; 32],
    data: &[u8],
) -> Result<(), &'static str> {
    verify_metadata(signed, publisher, key)?;
    let s = &signed.script;
    if data.len() as u64 != s.size
        || data.contains(&0)
        || std::str::from_utf8(data).is_err()
        || ring::digest::digest(&ring::digest::SHA256, data).as_ref()
            != module_bundle::decode_hex::<32>(&s.sha256).ok_or("invalid script digest")?
    {
        return Err("invalid script artifact");
    }
    Ok(())
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ScriptInput {
    Ping {},
    PackageAssess {
        package: String,
        desired_version: String,
    },
}
impl ScriptInput {
    pub(crate) fn valid_for(&self, script: &ScriptRelease) -> bool {
        match self {
            Self::Ping {} => script.schema == SCHEMA,
            Self::PackageAssess {
                package,
                desired_version,
            } => {
                script.schema == stratum_module_sdk::package_assess::SCHEMA
                    && stratum_module_sdk::package_assess::Request::new(
                        package,
                        desired_version,
                        stratum_module_sdk::package_assess::Observation::Missing,
                    )
                    .is_ok()
            }
        }
    }
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ScriptResult {
    Ping {
        reply: Envelope,
    },
    PackageAssess {
        package: String,
        desired_version: String,
        verdict: stratum_module_sdk::package_assess::Verdict,
    },
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub(crate) script: String,
    pub(crate) version: String,
    pub(crate) sha256: String,
    pub(crate) result: ScriptResult,
}
pub(crate) fn valid_receipt(s: &ScriptRelease, input: &ScriptInput, detail: &str) -> bool {
    let Ok(r) = serde_json::from_str::<Receipt>(detail) else {
        return false;
    };
    if r.script != s.id || r.version != s.version || r.sha256 != s.sha256 {
        return false;
    }
    match (input, r.result) {
        (ScriptInput::Ping {}, ScriptResult::Ping { reply }) => {
            reply == Envelope::ping(&s.id).pong()
        }
        (
            ScriptInput::PackageAssess {
                package,
                desired_version,
            },
            ScriptResult::PackageAssess {
                package: p,
                desired_version: v,
                verdict,
            },
        ) => {
            &p == package
                && &v == desired_version
                && verdict != stratum_module_sdk::package_assess::Verdict::QueryError
        }
        _ => false,
    }
}
