//! Explicit, local, aggregate-only operator support export.
//! Never fetch task detail, raw inventory, artifacts, keys or database files.
mod output;
use crate::{
    api::{valid_id, valid_token},
    service_operations_contract::id_valid,
    transport::{body::read_bounded, client::server_client},
};
use reqwest::{blocking::Client, StatusCode, Url};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    env,
    io::Read,
    path::Path,
};

const RESPONSE_LIMIT: u64 = 512 * 1024;
const ROSTER_LIMIT: usize = 2048;
const RECENT_SECONDS: i64 = 300;
type Result<T> = std::result::Result<T, &'static str>;
type Counts = BTreeMap<&'static str, usize>;

fn count(map: &mut Counts, key: &'static str) {
    *map.entry(key).or_default() += 1;
}

// Nullable fields are required on the exact current API wire.
fn present_option<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(de)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    id: String,
    #[serde(deserialize_with = "present_option")]
    last_seen_at: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustPage {
    group: String,
    #[serde(deserialize_with = "present_option")]
    server_policy_sha256: Option<String>,
    items: Vec<TrustDevice>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustDevice {
    id: String,
    #[serde(deserialize_with = "present_option")]
    last_seen_at: Option<i64>,
    #[serde(deserialize_with = "present_option")]
    inventory_received_at: Option<i64>,
    status: String,
    #[serde(deserialize_with = "present_option")]
    observed_policy_sha256: Option<String>,
    #[serde(deserialize_with = "present_option")]
    observed_revision: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FencePage {
    group: String,
    source: String,
    schema_version: i64,
    supported: bool,
    observed_at: i64,
    items: Vec<Fence>,
    #[serde(deserialize_with = "present_option")]
    next_after: Option<String>,
}
#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
enum Fence {
    Service {
        id: String,
        group: String,
        device: String,
        epoch: String,
        unit: String,
        verb: crate::service_operations_contract::Verb,
        issued_at: i64,
        deadline: i64,
        #[serde(deserialize_with = "present_option")]
        terminal_at: Option<i64>,
        state: String,
        reason: String,
    },
    Rollout {
        id: String,
        group: String,
        device: String,
        rollout_id: String,
        stage: String,
        attempt: i64,
        #[serde(deserialize_with = "present_option")]
        lease_until: Option<i64>,
        state: String,
        reason: String,
    },
}
#[derive(Serialize)]
struct Devices {
    total: usize,
    never_seen: usize,
    seen_within_300s: usize,
    stale: usize,
    future_timestamp: usize,
}
#[derive(Serialize)]
struct Trust {
    configured_server_policy: bool,
    roster_matches_devices: bool,
    statuses: Counts,
}
#[derive(Serialize)]
struct FenceSummary {
    supported: bool,
    sample_count: usize,
    truncated: bool,
    states: Counts,
    reasons: Counts,
    persisted_uncertain: usize,
}
#[derive(Serialize)]
struct Fences {
    service: FenceSummary,
    rollout: FenceSummary,
}
#[derive(Serialize)]
struct Bundle {
    schema: u32,
    database_schema_version: i64,
    observed_at: i64,
    devices: Devices,
    trust: Trust,
    fences: Fences,
}

fn digest_ok(value: Option<&str>) -> bool {
    value.is_none_or(|v| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}
fn timestamp_ok(value: Option<i64>) -> bool {
    value.is_none_or(|v| v >= 0)
}
fn read<T: serde::de::DeserializeOwned>(reader: impl Read) -> Result<T> {
    let bytes = read_bounded(reader, RESPONSE_LIMIT).map_err(|e| {
        e.redacted(
            "support response read failed",
            "support response exceeds size limit",
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid support response schema")
}
fn request<T: serde::de::DeserializeOwned>(
    client: &Client,
    base: &Url,
    token: &str,
    path: &str,
    group: &str,
    source: Option<&str>,
) -> Result<T> {
    let mut url = base.join(path).map_err(|_| "invalid support route")?;
    url.query_pairs_mut().append_pair("group", group);
    if let Some(source) = source {
        url.query_pairs_mut().append_pair("source", source);
    }
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .map_err(|_| "support HTTPS request failed")?;
    if response.status() != StatusCode::OK {
        return Err("support API refused request");
    }
    if response
        .content_length()
        .is_some_and(|n| n > RESPONSE_LIMIT)
    {
        return Err("support response exceeds size limit");
    }
    if response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return Err("invalid support response content type");
    }
    read(response)
}

fn summarize_devices(rows: Vec<Device>, now: i64) -> Result<(Devices, HashSet<String>)> {
    if rows.len() > ROSTER_LIMIT {
        return Err("support roster exceeds limit");
    }
    let mut summary = Devices {
        total: rows.len(),
        never_seen: 0,
        seen_within_300s: 0,
        stale: 0,
        future_timestamp: 0,
    };
    let mut roster = HashSet::new();
    for row in rows {
        if !valid_id(&row.id) || !roster.insert(row.id) || !timestamp_ok(row.last_seen_at) {
            return Err("invalid support device roster");
        }
        match row.last_seen_at {
            None => summary.never_seen += 1,
            Some(at) if at > now => summary.future_timestamp += 1,
            Some(at) if now - at <= RECENT_SECONDS => summary.seen_within_300s += 1,
            Some(_) => summary.stale += 1,
        }
    }
    Ok((summary, roster))
}
fn summarize_trust(page: TrustPage, group: &str, roster: &HashSet<String>) -> Result<Trust> {
    if page.group != group
        || page.items.len() > ROSTER_LIMIT
        || !digest_ok(page.server_policy_sha256.as_deref())
    {
        return Err("invalid support trust scope or roster");
    }
    let mut seen = HashSet::new();
    let mut statuses = Counts::new();
    for row in page.items {
        if !valid_id(&row.id)
            || !seen.insert(row.id)
            || !timestamp_ok(row.last_seen_at)
            || !timestamp_ok(row.inventory_received_at)
            || !digest_ok(row.observed_policy_sha256.as_deref())
        {
            return Err("invalid support trust observation");
        }
        let key = match row.status.as_str() {
            "not_reported" => "not_reported",
            "invalid_report" => "invalid_report",
            "legacy_single_key" => "legacy_single_key",
            "not_configured" => "not_configured",
            "unavailable" => "unavailable",
            "matches_server_policy" => "matches_server_policy",
            "different_policy" => "different_policy",
            "server_policy_unavailable" => "server_policy_unavailable",
            _ => return Err("invalid support trust status"),
        };
        let file = matches!(
            key,
            "matches_server_policy" | "different_policy" | "server_policy_unavailable"
        );
        if file != (row.observed_policy_sha256.is_some() && row.observed_revision.is_some())
            || (!file && (row.observed_policy_sha256.is_some() || row.observed_revision.is_some()))
        {
            return Err("invalid support trust observation");
        }
        let expected = page.server_policy_sha256.as_deref();
        let observed = row.observed_policy_sha256.as_deref();
        if match key {
            "matches_server_policy" => expected.is_none() || expected != observed,
            "different_policy" => expected.is_none() || expected == observed,
            "server_policy_unavailable" => expected.is_some(),
            _ => false,
        } {
            return Err("invalid support trust classification");
        }
        count(&mut statuses, key);
    }
    Ok(Trust {
        configured_server_policy: page.server_policy_sha256.is_some(),
        roster_matches_devices: seen == *roster,
        statuses,
    })
}
fn task_id(id: &str) -> bool {
    id.parse::<i64>()
        .is_ok_and(|v| v > 0 && v.to_string() == id)
}
fn summarize_fences(
    page: FencePage,
    group: &str,
    source: &str,
) -> Result<(FenceSummary, i64, i64)> {
    let supported = match source {
        "service" => page.schema_version == 7,
        "rollout" => (3..=7).contains(&page.schema_version),
        _ => false,
    };
    if page.group != group
        || page.source != source
        || !(0..=7).contains(&page.schema_version)
        || page.observed_at < 0
        || page.supported != supported
        || page.items.len() > 50
        || (!supported && (!page.items.is_empty() || page.next_after.is_some()))
        || (page.next_after.is_some() && page.items.len() != 50)
    {
        return Err("invalid support fence page");
    }
    let mut states = Counts::new();
    let mut reasons = Counts::new();
    let mut persisted_uncertain = 0;
    let mut previous: Option<String> = None;
    for row in page.items.iter() {
        let (id, state, reason, persisted) = match row {
            Fence::Service {
                id,
                group: g,
                device,
                epoch,
                unit,
                verb,
                issued_at,
                deadline,
                terminal_at,
                state,
                reason,
            } => {
                let _ = verb; // Typed, but never exported.
                if source != "service"
                    || g != group
                    || !valid_id(device)
                    || !id_valid(id)
                    || !id_valid(epoch)
                    || unit != crate::service_operations_contract::UNIT
                    || *issued_at < 0
                    || deadline
                        .checked_sub(*issued_at)
                        .is_none_or(|v| !(1..=120).contains(&v))
                    || terminal_at.is_some_and(|v| v < *issued_at)
                {
                    return Err("invalid support service fence");
                }
                let reason = match reason.as_str() {
                    "awaiting_receipt" => "awaiting_receipt",
                    "epoch_closed" => "epoch_closed",
                    "epoch_not_active" => "epoch_not_active",
                    "clock_regressed" => "clock_regressed",
                    "credential_inactive" => "credential_inactive",
                    "lease_expired" => "lease_expired",
                    "agent_uncertain" => "agent_uncertain",
                    _ => return Err("invalid support service fence reason"),
                };
                if terminal_at.is_some()
                    && matches!(reason, "awaiting_receipt" | "epoch_not_active")
                    || reason == "agent_uncertain" && terminal_at.is_none()
                {
                    return Err("invalid support service fence");
                }
                (id, state, reason, terminal_at.is_some())
            }
            Fence::Rollout {
                id,
                group: g,
                device,
                rollout_id,
                stage,
                attempt,
                lease_until,
                state,
                reason,
            } => {
                if source != "rollout"
                    || g != group
                    || !valid_id(device)
                    || !task_id(id)
                    || !valid_id(rollout_id)
                    || !matches!(stage.as_str(), "test" | "pilot" | "production")
                    || *attempt <= 0
                    || !timestamp_ok(*lease_until)
                {
                    return Err("invalid support rollout fence");
                }
                let reason = match reason.as_str() {
                    "awaiting_receipt" => "awaiting_receipt",
                    "stopped_rollout" => "stopped_rollout",
                    _ => return Err("invalid support rollout fence reason"),
                };
                (id, state, reason, false)
            }
        };
        if let Some(last) = &previous {
            let ordered = if source == "service" {
                id > last
            } else {
                id.parse::<i64>().unwrap_or(0) > last.parse::<i64>().unwrap_or(0)
            };
            if !ordered {
                return Err("invalid support fence ordering");
            }
        }
        previous = Some(id.clone());
        let expected = if reason == "awaiting_receipt" {
            "issued_live"
        } else {
            "uncertain_fenced"
        };
        if state != expected {
            return Err("invalid support fence state");
        }
        count(&mut states, expected);
        count(&mut reasons, reason);
        if persisted {
            persisted_uncertain += 1;
        }
    }
    if page.next_after.is_some() && page.next_after != previous {
        return Err("invalid support fence cursor");
    }
    Ok((
        FenceSummary {
            supported,
            sample_count: page.items.len(),
            truncated: page.next_after.is_some(),
            states,
            reasons,
            persisted_uncertain,
        },
        page.schema_version,
        page.observed_at,
    ))
}

pub(crate) fn run(group: &str, path: &Path) -> Result<()> {
    if !valid_id(group) {
        return Err("invalid support group");
    }
    let destination = output::Destination::open(path)?;
    let token =
        env::var("STRATUM_CORE_TOKEN").map_err(|_| "support operator credential required")?;
    if !valid_token(&token) {
        return Err("support operator credential required");
    }
    let origin = env::var("STRATUM_CORE_URL").map_err(|_| "support HTTPS origin required")?;
    let ca = env::var_os("STRATUM_CORE_CA_CERT").ok_or("support pinned CA required")?;
    let (base, client) = server_client(&origin, Some(Path::new(&ca)))
        .map_err(|_| "support HTTPS origin or CA invalid")?;
    if base.scheme() != "https" {
        return Err("support HTTPS origin required");
    }
    let devices = request(&client, &base, &token, "/v1/devices", group, None)?;
    let trust = request(
        &client,
        &base,
        &token,
        "/v1/modules/trust-status",
        group,
        None,
    )?;
    let service = request(
        &client,
        &base,
        &token,
        "/v1/reconciliation/fences",
        group,
        Some("service"),
    )?;
    let rollout = request(
        &client,
        &base,
        &token,
        "/v1/reconciliation/fences",
        group,
        Some("rollout"),
    )?;
    let (service, version, now) = summarize_fences(service, group, "service")?;
    let (rollout, other_version, other_now) = summarize_fences(rollout, group, "rollout")?;
    if version != other_version || other_now < now {
        return Err("support server schema or clock changed");
    }
    let (devices, roster) = summarize_devices(devices, other_now)?;
    let trust = summarize_trust(trust, group, &roster)?;
    let bundle = Bundle {
        schema: 1,
        database_schema_version: version,
        observed_at: other_now,
        devices,
        trust,
        fences: Fences { service, rollout },
    };
    let mut bytes = serde_json::to_vec_pretty(&bundle).map_err(|_| "support encoding failed")?;
    bytes.push(b'\n');
    destination.publish(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bounded_exact_input_rejects_unknown_fields_missing_nullable_and_oversize() {
        let valid = br#"[{"id":"pc","last_seen_at":null}]"#;
        assert!(read::<Vec<Device>>(&valid[..]).is_ok());
        for bad in [
            br#"[{"id":"pc"}]"#.as_slice(),
            br#"[{"id":"pc","last_seen_at":null,"secret":"hidden"}]"#.as_slice(),
            br#"[{"id":"pc","id":"peer","last_seen_at":null}]"#.as_slice(),
        ] {
            assert!(read::<Vec<Device>>(bad).is_err());
        }
        assert!(read::<Vec<Device>>(&vec![b' '; RESPONSE_LIMIT as usize + 1][..]).is_err());
    }
    #[test]
    fn aggregate_counts_never_include_identifiers_and_refuse_roster_overflow() {
        let input = vec![
            Device {
                id: "private-a".into(),
                last_seen_at: None,
            },
            Device {
                id: "private-b".into(),
                last_seen_at: Some(100),
            },
            Device {
                id: "private-c".into(),
                last_seen_at: Some(1),
            },
            Device {
                id: "private-d".into(),
                last_seen_at: Some(501),
            },
        ];
        let (summary, roster) = summarize_devices(input, 500).unwrap();
        let encoded = serde_json::to_string(&summary).unwrap();
        assert!(!encoded.contains("private-"));
        assert_eq!(summary.total, 4);
        assert_eq!(summary.never_seen, 1);
        assert_eq!(summary.stale, 2);
        assert_eq!(summary.future_timestamp, 1);
        assert!(summarize_devices(
            (0..=ROSTER_LIMIT)
                .map(|n| Device {
                    id: format!("p-{n}"),
                    last_seen_at: None
                })
                .collect(),
            500
        )
        .is_err());
        let forged = TrustPage {
            group: "lab".into(),
            server_policy_sha256: None,
            items: vec![TrustDevice {
                id: "private-a".into(),
                last_seen_at: None,
                inventory_received_at: None,
                status: "private-secret-status".into(),
                observed_policy_sha256: None,
                observed_revision: None,
            }],
        };
        assert!(summarize_trust(forged, "lab", &roster).is_err());
    }
    #[test]
    fn fence_counts_are_fixed_and_cursor_must_be_exact() {
        let value = json!({"group":"lab","source":"rollout","schema_version":7,"supported":true,
                        "observed_at":100,"items":[{"source":"rollout","id":"1","group":"lab",
                        "device":"secret-device","rollout_id":"secret-rollout","stage":"test","attempt":1,
                        "lease_until":null,"state":"uncertain_fenced","reason":"stopped_rollout"}],"next_after":null});
        let (summary, _, _) = summarize_fences(
            serde_json::from_value(value.clone()).unwrap(),
            "lab",
            "rollout",
        )
        .unwrap();
        assert_eq!(summary.sample_count, 1);
        assert!(!serde_json::to_string(&summary).unwrap().contains("secret-"));
        let mut bad = value.clone();
        bad["items"][0]["reason"] = json!("secret-reason");
        assert!(summarize_fences(serde_json::from_value(bad).unwrap(), "lab", "rollout").is_err());
        let mut wrong = value.clone();
        wrong["next_after"] = json!("1");
        assert!(
            summarize_fences(serde_json::from_value(wrong).unwrap(), "lab", "rollout").is_err()
        );
    }
}
