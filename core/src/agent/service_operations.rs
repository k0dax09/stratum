//! Explicit one-shot lab command. Never accessed by normal agent polling.
use super::{enrollment, local_db, service_helper};
use crate::{
    api::valid_token,
    module_bundle::valid_id,
    service_operations_contract::{
        id_valid, AssignmentWire, Denial, Issue, Phase, Receipt, ReceiptInput, RecordView, Report,
        LEASE_SECONDS,
    },
    transport::{body::read_bounded, client::server_client},
};
use reqwest::{StatusCode, Url};
use std::{
    env,
    error::Error,
    io::Read,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_BODY: u64 = 4096;
const SKEW: i64 = 5;
const HELPER_BUDGET: Duration = Duration::from_secs(55);
const CLAIM_BUDGET: Duration = Duration::from_secs(8);

fn grant() -> Result<bool> {
    let signed = match env::var("STRATUM_CORE_SERVICE_OPERATION_GRANT").as_deref() {
        Ok("service.control.experiment") => false,
        Ok("service.control.experiment.signed") => true,
        _ => return Err("service.control.experiment is not granted".into()),
    };
    // A privileged agent is never a substitute for the narrow helper.
    if unsafe { libc::getuid() } == 0 || unsafe { libc::geteuid() } == 0 {
        return Err("service operation agent must be unprivileged".into());
    }
    Ok(signed)
}
fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}
struct Clock {
    wall: i64,
    monotonic: Instant,
}
impl Clock {
    fn start() -> Result<Self> {
        Ok(Self {
            wall: now()?,
            monotonic: Instant::now(),
        })
    }
    fn checked(&self) -> Result<i64> {
        let actual = now()?;
        let elapsed = i64::try_from(self.monotonic.elapsed().as_secs())?;
        let projected = self
            .wall
            .checked_add(elapsed)
            .ok_or("local clock overflow")?;
        if actual.abs_diff(projected) > 2 {
            return Err("local wall clock changed".into());
        }
        Ok(actual)
    }
}
fn fresh(assignment: &AssignmentWire, beginning: &Clock, wall: i64) -> bool {
    assignment.issued_at >= 0
        && assignment.deadline.checked_sub(assignment.issued_at) == Some(LEASE_SECONDS)
        && assignment.issued_at >= beginning.wall.saturating_sub(SKEW)
        && assignment.issued_at <= wall.saturating_add(SKEW)
        && assignment.deadline.saturating_sub(wall) >= 65
        && beginning.monotonic.elapsed() <= CLAIM_BUDGET
}
fn bounded<T: serde::de::DeserializeOwned>(response: impl Read) -> Result<T> {
    let bytes = read_bounded(response, MAX_BODY).map_err(|e| {
        e.redacted(
            "service operation response read failed",
            "oversized service operation response",
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid typed service operation response".into())
}
fn exact(assignment: &AssignmentWire, id: &str, epoch: &str, device: &str, group: &str) -> bool {
    assignment.id == id
        && assignment.epoch == epoch
        && assignment.device == device
        && assignment.group == group
        && id_valid(&assignment.id)
        && id_valid(&assignment.epoch)
        && valid_id(&assignment.device)
        && valid_id(&assignment.group)
        && assignment.command.valid()
}
fn authorization_frame(assignment: &AssignmentWire, signed_profile: bool) -> Result<Option<&str>> {
    Ok(match (signed_profile, &assignment.authorization) {
        (false, None) => None,
        (true, Some(frame)) => {
            let proof = stratum_service_lease::SignedLease::parse(frame.as_bytes())
                .map_err(|_| "invalid signed assignment envelope")?;
            if proof.lease != assignment.unsigned_lease()? {
                return Err("signed assignment binding mismatch; inspect server".into());
            }
            Some(frame.as_str())
        }
        _ => return Err("service operation lease profile mismatch; inspect server".into()),
    })
}
fn confirmation(record: &RecordView, assignment: &AssignmentWire, report: &Report) -> bool {
    let expected = match report {
        Report::Applied { .. } => Phase::Applied,
        Report::Denied { .. } => Phase::Denied,
        Report::Uncertain => Phase::Uncertain,
    };
    record.id == assignment.id
        && record.epoch == assignment.epoch
        && record.device == assignment.device
        && record.group == assignment.group
        && record.command == assignment.command
        && record.phase == expected
        && record.created_at >= 0
        && record.created_at <= assignment.issued_at
        && record.issue
            == Some(Issue {
                issued_at: assignment.issued_at,
                deadline: assignment.deadline,
            })
        && record.terminal.as_ref().is_some_and(|t| {
            t.at >= assignment.issued_at
                && t.at < assignment.deadline
                && t.receipt
                    == Receipt::Agent {
                        report: report.clone(),
                    }
        })
}

pub(crate) fn observe() -> Result<()> {
    grant()?;
    let observation = service_helper::observe()?;
    println!("{}", serde_json::to_string(&observation)?);
    Ok(())
}

pub(crate) fn run(id: &str, epoch: &str) -> Result<()> {
    let signed_profile = grant()?;
    if !id_valid(id) || !id_valid(epoch) {
        return Err("invalid service operation ID or epoch".into());
    }
    if env::var_os("STRATUM_CORE_AGENT_TOKEN").is_some() {
        return Err(
            "service operations require saved enrolled credential, not token override".into(),
        );
    }
    let device = env::var("STRATUM_CORE_SERVICE_OPERATION_DEVICE")?;
    let group = env::var("STRATUM_CORE_SERVICE_OPERATION_GROUP")?;
    if !valid_id(&device) || !valid_id(&group) {
        return Err("invalid expected device or group".into());
    }
    let raw = env::var("STRATUM_CORE_URL")?;
    // This phase is deliberately same-guest only. No hostname, private LAN,
    // proxy, redirect, or developer cleartext mode.
    let url = Url::parse(&raw).map_err(|_| "invalid service operation URL")?;
    if url.scheme() != "https" || url.host_str() != Some("127.0.0.1") {
        return Err("service operation experiment requires numeric loopback HTTPS".into());
    }
    let ca = env::var("STRATUM_CORE_CA_CERT")?;
    let path = env::var("STRATUM_CORE_AGENT_DB")?;
    let path = Path::new(&path);
    // Serialize against cooperating local key reissue; no local credential
    // write. The server independently checks current credential in every tx.
    let _lock = local_db::lock_credentials(path)?;
    let token =
        enrollment::token(path, &raw).map_err(|_| "saved confirmed credential unavailable")?;
    if !valid_token(&token) {
        return Err("invalid saved agent credential".into());
    }
    let (base, client) = server_client(&raw, Some(Path::new(&ca)))
        .map_err(|_| "invalid pinned HTTPS configuration")?;

    // Proof of root-owned local socket, peer and actual read-only observation
    // before consuming a one-shot claim. UID/policy/fixture refusal leaves queued.
    let observed = service_helper::observe()?;
    let beginning = Clock::start()?;
    let response = client
        .post(base.join(&format!("v1/agent/service-operations/{id}/claim"))?)
        .bearer_auth(&token)
        .json(&if signed_profile {
            serde_json::json!({"epoch":epoch,"authorization_profile":"signed-v1"})
        } else {
            serde_json::json!({"epoch":epoch})
        })
        .send()
        .map_err(|_| "service operation claim unavailable; inspect server (never retry)")?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "service operation not newly issued (HTTP {}); inspect server",
            response.status().as_u16()
        )
        .into());
    }
    let assignment: AssignmentWire = bounded(response)?;
    if !exact(&assignment, id, epoch, &device, &group) {
        // Assignment is not safe to use even as a receipt binding. The
        // server's issued lease expires to uncertain without any execution.
        return Err("service operation assignment binding mismatch; inspect server".into());
    }
    let signed_frame = authorization_frame(&assignment, signed_profile)?;
    let report = match beginning.checked() {
        Ok(wall) if fresh(&assignment, &beginning, wall) => {
            if observed != assignment.command.before {
                Report::Denied {
                    reason: Denial::StalePrecondition,
                }
            } else {
                // Exactly one control frame. Local helper journal is durable
                // before systemctl; timeout/disconnect => uncertain.
                service_helper::control(id, &assignment.command, signed_frame, HELPER_BUDGET)
            }
        }
        _ => Report::Uncertain,
    };
    // If the deadline is gone or clock moved, never report false success;
    // the persisted issued record will settle to a device uncertainty fence.
    let wall = beginning
        .checked()
        .map_err(|_| "local clock changed after claim; inspect server")?;
    if wall.saturating_add(SKEW) >= assignment.deadline
        || beginning.monotonic.elapsed() > Duration::from_secs(83)
    {
        return Err("service operation lease may have expired; inspect server".into());
    }
    let input = ReceiptInput {
        id: id.into(),
        epoch: epoch.into(),
        issued_at: assignment.issued_at,
        deadline: assignment.deadline,
        report: report.clone(),
    };
    let reply = client
        .post(base.join("v1/agent/service-operations/receipt")?)
        .bearer_auth(&token)
        .json(&input)
        .send()
        .map_err(|_| "service operation receipt unconfirmed; inspect server (never repeat)")?;
    if reply.status() != StatusCode::OK {
        return Err(format!(
            "service operation receipt refused (HTTP {}); inspect server",
            reply.status().as_u16()
        )
        .into());
    }
    let record: RecordView = bounded(reply)?;
    if !confirmation(&record, &assignment, &report) {
        return Err("service operation receipt mismatch; inspect server".into());
    }
    println!("{}", serde_json::to_string(&record)?);
    if report == Report::Uncertain {
        return Err("service operation uncertain; device remains fenced".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_operations_contract::{Command, Observation, State, Verb, UNIT};
    fn assignment() -> AssignmentWire {
        AssignmentWire {
            id: "11".repeat(16),
            epoch: "22".repeat(16),
            device: "pc-lab".into(),
            group: "lab".into(),
            command: Command {
                unit: UNIT.into(),
                verb: Verb::Restart,
                before: Observation {
                    boot: "33".repeat(16),
                    state: State::Active,
                    invocation: Some("44".repeat(16)),
                    changed: 1,
                },
            },
            issued_at: 100,
            deadline: 190,
            authorization: None,
        }
    }
    #[test]
    fn assignment_scope_clock_and_shape_are_exact() {
        let a = assignment();
        let clock = Clock {
            wall: 100,
            monotonic: Instant::now(),
        };
        assert!(exact(&a, &a.id, &a.epoch, "pc-lab", "lab"));
        assert!(!exact(&a, &a.id, &a.epoch, "pc-other", "lab"));
        assert!(!exact(&a, &a.id, &a.epoch, "pc-lab", "other"));
        assert!(fresh(&a, &clock, 100));
        assert_eq!(authorization_frame(&a, false).unwrap(), None);
        assert!(authorization_frame(&a, true).is_err());
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut signed = a.clone();
        signed.authorization = Some(
            a.unsigned_lease()
                .unwrap()
                .sign(&key)
                .unwrap()
                .encode()
                .unwrap(),
        );
        assert!(authorization_frame(&signed, false).is_err());
        assert_eq!(
            authorization_frame(&signed, true).unwrap(),
            signed.authorization.as_deref()
        );
        signed.device = "pc-other".into();
        assert!(authorization_frame(&signed, true).is_err());

        assert!(!fresh(&a, &clock, 94));
        assert!(!fresh(&a, &clock, 130));
        let mut invalid = a.clone();
        invalid.deadline += 1;
        assert!(!fresh(&invalid, &clock, 100));
        let mut unknown = serde_json::to_value(&a).unwrap();
        unknown["unexpected"] = serde_json::json!(true);
        assert!(bounded::<AssignmentWire>(&serde_json::to_vec(&unknown).unwrap()[..]).is_err());
        assert!(bounded::<AssignmentWire>(&vec![0; MAX_BODY as usize + 1][..]).is_err());
        let mut inactive = serde_json::to_value(&a).unwrap();
        inactive["command"]["verb"] = serde_json::json!("start");
        inactive["command"]["before"]["state"] = serde_json::json!("inactive");
        inactive["command"]["before"]["invocation"] = serde_json::Value::Null;
        assert!(bounded::<AssignmentWire>(&serde_json::to_vec(&inactive).unwrap()[..]).is_ok());
        inactive["command"]["before"]
            .as_object_mut()
            .unwrap()
            .remove("invocation");
        assert!(bounded::<AssignmentWire>(&serde_json::to_vec(&inactive).unwrap()[..]).is_err());
    }
    #[test]
    fn confirmation_requires_exact_issue_and_outcome() {
        use crate::service_operations_contract::Terminal;
        let a = assignment();
        let report = Report::Denied {
            reason: Denial::StalePrecondition,
        };
        let mut record = RecordView {
            id: a.id.clone(),
            epoch: a.epoch.clone(),
            device: a.device.clone(),
            group: a.group.clone(),
            command: a.command.clone(),
            created_at: 98,
            phase: Phase::Denied,
            issue: Some(Issue {
                issued_at: a.issued_at,
                deadline: a.deadline,
            }),
            terminal: Some(Terminal {
                at: 102,
                receipt: Receipt::Agent {
                    report: report.clone(),
                },
            }),
        };
        assert!(confirmation(&record, &a, &report));
        record.terminal.as_mut().unwrap().at = 190;
        assert!(!confirmation(&record, &a, &report));
        record.terminal.as_mut().unwrap().at = 103;
        record.group = "other".into();
        assert!(!confirmation(&record, &a, &report));
    }
}
