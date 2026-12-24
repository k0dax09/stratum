//! Experimental local service-control protocol; not a fleet action or grant.
mod journal;
pub use journal::{Journal, Record};
pub const UNIT: &str = "stratum-service-control-fixture.service";
pub const MAX_FRAME: usize = stratum_service_lease::MAX_FRAME;
pub const MAX_POLICY: usize = 768;
use stratum_service_lease::{Clock, Scope, SignedLease};
pub type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Op {
    Start,
    Stop,
    Restart,
}
impl Op {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "restart" => Ok(Self::Restart),
            _ => Err("unsupported_operation"),
        }
    }
    pub fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Inactive,
}
impl State {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "active" => Ok(Self::Active),
            "inactive" => Ok(Self::Inactive),
            _ => Err("invalid_state"),
        }
    }
    fn token(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
        }
    }
}
pub fn hex_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}
fn number(value: &str) -> Result<u64> {
    let parsed = value.parse::<u64>().map_err(|_| "invalid_integer")?;
    if parsed.to_string() != value {
        return Err("invalid_integer");
    }
    Ok(parsed)
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub boot: String,
    pub state: State,
    pub invocation: String,
    pub changed: u64,
}
impl Observation {
    pub fn parse(fields: &[&str]) -> Result<Self> {
        let [boot, state, invocation, changed] = fields else {
            return Err("invalid_observation");
        };
        let state = State::parse(state)?;
        if !hex_id(boot)
            || !(hex_id(invocation) || (*invocation == "-" && state == State::Inactive))
        {
            return Err("invalid_observation");
        }
        Ok(Self {
            boot: (*boot).into(),
            state,
            invocation: (*invocation).into(),
            changed: number(changed)?,
        })
    }
    pub fn encode(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}",
            self.boot,
            self.state.token(),
            self.invocation,
            self.changed
        )
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Control {
    pub id: String,
    pub op: Op,
    pub before: Observation,
    signed: Option<Box<SignedLease>>,
}
impl Control {
    pub fn encode(&self) -> Result<String> {
        if let Some(signed) = &self.signed {
            return signed.encode();
        }
        Ok(format!(
            "control\t{}\t{}\t{}\t{}\n",
            self.id,
            self.op.verb(),
            UNIT,
            self.before.encode()
        ))
    }
    fn signed_binding(&self) -> bool {
        self.signed.as_ref().is_some_and(|signed| {
            let l = &signed.lease;
            l.id == self.id
                && l.verb == self.op.verb()
                && l.boot == self.before.boot
                && l.state == self.before.state.token()
                && l.invocation == self.before.invocation
                && l.changed == self.before.changed
        })
    }
    pub fn noop(&self) -> bool {
        matches!(
            (self.op, self.before.state),
            (Op::Start, State::Active) | (Op::Stop, State::Inactive)
        )
    }
    fn permissible(&self) -> bool {
        self.op != Op::Restart || self.before.state == State::Active
    }
    pub fn confirms(&self, after: &Observation) -> bool {
        if self.noop() {
            return &self.before == after;
        }
        after.boot == self.before.boot
            && after.changed > self.before.changed
            && match self.op {
                Op::Start | Op::Restart => {
                    after.state == State::Active
                        && hex_id(&after.invocation)
                        && after.invocation != self.before.invocation
                }
                Op::Stop => after.state == State::Inactive,
            }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Observe,
    Control(Control),
}
pub fn parse_request(raw: &[u8]) -> Result<Request> {
    if raw.len() > MAX_FRAME {
        return Err("invalid_frame");
    }
    if raw.starts_with(b"control-signed-v1\t") {
        let signed = SignedLease::parse(raw)?;
        let l = &signed.lease;
        let control = Control {
            id: l.id.clone(),
            op: Op::parse(&l.verb)?,
            before: Observation {
                boot: l.boot.clone(),
                state: State::parse(&l.state)?,
                invocation: l.invocation.clone(),
                changed: l.changed,
            },
            signed: Some(Box::new(signed)),
        };
        if !control.signed_binding() {
            return Err("invalid_lease");
        }
        return Ok(Request::Control(control));
    }
    if raw.len() > 512 {
        return Err("invalid_frame");
    }
    let body = std::str::from_utf8(raw)
        .map_err(|_| "invalid_frame")?
        .strip_suffix('\n')
        .ok_or("invalid_frame")?;
    let fields: Vec<_> = body.split('\t').collect();
    match fields.as_slice() {
        ["observe", unit] if *unit == UNIT => Ok(Request::Observe),
        ["control", id, op, unit, boot, state, invocation, changed]
            if *unit == UNIT && hex_id(id) =>
        {
            Ok(Request::Control(Control {
                id: (*id).into(),
                op: Op::parse(op)?,
                before: Observation::parse(&[boot, state, invocation, changed])?,
                signed: None,
            }))
        }
        _ => Err("invalid_frame"),
    }
}
pub struct Policy {
    uid: u32,
    ops: Vec<Op>,
    scope: Option<Scope>,
}
impl Policy {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_POLICY {
            return Err("invalid_policy");
        }
        let text = std::str::from_utf8(raw).map_err(|_| "invalid_policy")?;
        let fields: Vec<_> = text
            .strip_suffix('\n')
            .ok_or("invalid_policy")?
            .split('\n')
            .collect();
        let (uid, unit, scope) = match fields.as_slice() {
            ["schema\t1", uid, unit] => (*uid, *unit, None),
            ["schema\t2", uid, unit, key, epoch, device, group, boot, anchor] => {
                let key =
                    stratum_service_lease::hex(key.strip_prefix("key\t").ok_or("invalid_policy")?)?;
                let anchor = anchor.strip_prefix("anchor\t").ok_or("invalid_policy")?;
                let (unix, boottime) = anchor.split_once('\t').ok_or("invalid_policy")?;
                let scope = Scope {
                    key,
                    epoch: epoch
                        .strip_prefix("epoch\t")
                        .ok_or("invalid_policy")?
                        .into(),
                    device: device
                        .strip_prefix("device\t")
                        .ok_or("invalid_policy")?
                        .into(),
                    group: group
                        .strip_prefix("group\t")
                        .ok_or("invalid_policy")?
                        .into(),
                    boot: boot.strip_prefix("boot\t").ok_or("invalid_policy")?.into(),
                    anchor_unix: i64::try_from(number(unix)?).map_err(|_| "invalid_policy")?,
                    anchor_boottime: i64::try_from(number(boottime)?)
                        .map_err(|_| "invalid_policy")?,
                };
                if !scope.valid() {
                    return Err("invalid_policy");
                }
                (*uid, *unit, Some(scope))
            }
            _ => return Err("invalid_policy"),
        };
        let uid = uid.strip_prefix("uid\t").ok_or("invalid_policy")?;
        let uid = u32::try_from(number(uid)?).map_err(|_| "invalid_policy")?;
        if uid == 0 {
            return Err("invalid_policy");
        }
        let ops = unit
            .strip_prefix(&format!("unit\t{UNIT}\t"))
            .ok_or("invalid_policy")?;
        let mut allowed = Vec::new();
        for op in ops.split(',') {
            let op = Op::parse(op)?;
            if allowed.contains(&op) {
                return Err("invalid_policy");
            }
            allowed.push(op);
        }
        Ok(Self {
            uid,
            ops: allowed,
            scope,
        })
    }
    pub fn authorize_peer(&self, uid: u32) -> Result<()> {
        if uid == self.uid {
            Ok(())
        } else {
            Err("peer_denied")
        }
    }
    pub fn authorize(&self, op: Op) -> Result<()> {
        if self.ops.contains(&op) {
            Ok(())
        } else {
            Err("operation_denied")
        }
    }
    fn authorize_request(
        &self,
        request: &Control,
        sample: &mut impl FnMut() -> Result<(String, Clock)>,
        reserve: i64,
    ) -> Result<()> {
        self.authorize(request.op)?;
        match (&self.scope, &request.signed) {
            (None, None) => Ok(()),
            (Some(scope), Some(signed)) if request.signed_binding() => {
                let (boot, clock) = sample()?;
                scope.authorize(signed, &boot, clock, reserve)
            }
            _ => Err("lease_profile_denied"),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Done(Observation),
    Uncertain,
}
impl Outcome {
    pub fn encode(&self) -> String {
        match self {
            Self::Done(observation) => format!("OK\t{}\n", observation.encode()),
            Self::Uncertain => "UNCERTAIN\n".into(),
        }
    }
}

/// Execute once under the caller's exclusive durable journal lock. The
/// underlying manager has no atomic compare-and-swap, so fixture isolation and
/// a final immediate precondition are required. Any ambiguity after intent
/// becomes a durable uncertain outcome, never another command invocation.
pub fn execute(
    journal: &Journal,
    policy: &Policy,
    request: &Control,
    mut sample: impl FnMut() -> Result<(String, Clock)>,
    mut observe: impl FnMut() -> Result<Observation>,
    mut invoke: impl FnMut(Op) -> Result<()>,
) -> Result<Outcome> {
    policy.authorize_request(request, &mut sample, 0)?;
    if let Some(previous) = journal.get(&request.id)? {
        if previous.request != *request {
            return Err("action_id_conflict");
        }
        return Ok(previous.outcome.unwrap_or(Outcome::Uncertain));
    }
    if !request.permissible() {
        return Err("invalid_precondition");
    }
    if observe()? != request.before {
        return Err("stale_precondition");
    }
    // Recheck prior to durable intent. Reserve 20s for the bounded
    // manager command itself; the second gate checks again just before invoke.
    policy.authorize_request(request, &mut sample, 20)?;
    journal.prepare(request)?;
    // Once intent exists we never remove it, including precondition changes
    // in the short interval between durable write and operation.
    let outcome = match observe() {
        Ok(current)
            if current == request.before
                && policy.authorize_request(request, &mut sample, 20).is_ok() =>
        {
            if request.noop() {
                Outcome::Done(current)
            } else if invoke(request.op).is_ok() {
                match observe() {
                    Ok(after)
                        if request.confirms(&after)
                            && policy.authorize_request(request, &mut sample, 0).is_ok() =>
                    {
                        Outcome::Done(after)
                    }
                    _ => Outcome::Uncertain,
                }
            } else {
                Outcome::Uncertain
            }
        }
        _ => Outcome::Uncertain,
    };
    if journal.finish(request, &outcome).is_err() {
        return Ok(Outcome::Uncertain);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn execute(
        journal: &Journal,
        policy: &Policy,
        request: &Control,
        observe: impl FnMut() -> Result<Observation>,
        invoke: impl FnMut(Op) -> Result<()>,
    ) -> Result<Outcome> {
        super::execute(
            journal,
            policy,
            request,
            || panic!("unsigned legacy profile cannot consult signed clock"),
            observe,
            invoke,
        )
    }
    use std::{cell::Cell, fs, os::unix::fs::PermissionsExt, path::PathBuf};
    fn policy() -> Policy {
        Policy::parse(format!("schema\t1\nuid\t611\nunit\t{UNIT}\tstart,stop,restart\n").as_bytes())
            .unwrap()
    }
    fn obs(state: State, invocation: &str, changed: u64) -> Observation {
        Observation {
            boot: "11".repeat(16),
            state,
            invocation: invocation.into(),
            changed,
        }
    }
    fn control(id: u8, op: Op, before: Observation) -> Control {
        Control {
            id: format!("{id:02x}").repeat(16),
            op,
            before,
            signed: None,
        }
    }
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn temp() -> Temp {
        let path = std::env::temp_dir().join(format!(
            "stratum-service-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Temp(path)
    }
    #[test]
    fn policy_and_protocol_are_exact() {
        let p = policy();
        assert!(p.authorize_peer(611).is_ok());
        assert!(p.authorize_peer(0).is_err());
        for unit in [
            "sshd.service",
            "systemd-networkd.service",
            "stratum-agent.service",
            "foo@bar.service",
            "*.service",
        ] {
            assert!(parse_request(format!("observe\t{unit}\n").as_bytes()).is_err());
            assert!(Policy::parse(
                format!("schema\t1\nuid\t611\nunit\t{unit}\tstart\n").as_bytes()
            )
            .is_err());
        }
        let req = control(1, Op::Restart, obs(State::Active, &"22".repeat(16), 5));
        assert_eq!(
            parse_request(req.encode().unwrap().as_bytes()),
            Ok(Request::Control(req))
        );
        assert!(
            Policy::parse(format!("schema\t1\nuid\t0\nunit\t{UNIT}\tstart\n").as_bytes()).is_err()
        );
        assert!(Policy::parse(
            format!("schema\t1\nuid\t611\nunit\t{UNIT}\tstart,start\n").as_bytes()
        )
        .is_err());
        assert!(parse_request(format!("observe\t{UNIT}\nextra").as_bytes()).is_err());
    }
    #[test]
    fn restart_replay_and_pending_crash_do_not_repeat() {
        let temp = temp();
        let owner = unsafe { libc::geteuid() };
        let j = Journal::open(&temp.0, owner).unwrap();
        let p = policy();
        let before = obs(State::Active, &"22".repeat(16), 10);
        let after = obs(State::Active, &"33".repeat(16), 20);
        let req = control(1, Op::Restart, before.clone());
        let called = Cell::new(0);
        assert_eq!(
            execute(
                &j,
                &p,
                &req,
                || Ok(if called.get() == 0 {
                    before.clone()
                } else {
                    after.clone()
                }),
                |_| {
                    called.set(1);
                    Ok(())
                }
            ),
            Ok(Outcome::Done(after.clone()))
        );
        assert_eq!(
            execute(
                &j,
                &p,
                &req,
                || panic!("replay observed"),
                |_| panic!("replay invoked")
            ),
            Ok(Outcome::Done(after))
        );
        let reused = control(1, Op::Stop, before.clone());
        assert_eq!(
            execute(&j, &p, &reused, || panic!(), |_| panic!()),
            Err("action_id_conflict")
        );
        let pending = control(2, Op::Restart, before);
        j.prepare(&pending).unwrap();
        drop(j);
        let j = Journal::open(&temp.0, owner).unwrap();
        assert_eq!(
            execute(&j, &p, &pending, || panic!(), |_| panic!()),
            Ok(Outcome::Uncertain)
        );
    }
    #[test]
    fn tampered_record_and_second_precondition_never_execute() {
        let temp = temp();
        let owner = unsafe { libc::geteuid() };
        let j = Journal::open(&temp.0, owner).unwrap();
        let p = policy();
        assert!(Journal::open(&temp.0, owner).is_err());
        let active = obs(State::Active, &"44".repeat(16), 10);
        let inactive = obs(State::Inactive, "-", 20);
        let r = control(4, Op::Restart, active.clone());
        let outside = temp.0.join("outside");
        fs::write(&outside, b"never change").unwrap();
        std::os::unix::fs::symlink(&outside, temp.0.join(&r.id)).unwrap();
        assert!(execute(&j, &p, &r, || panic!(), |_| panic!()).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"never change");
        fs::remove_file(temp.0.join(&r.id)).unwrap();
        fs::remove_file(&outside).unwrap();
        let n = Cell::new(0);
        assert_eq!(
            execute(
                &j,
                &p,
                &r,
                || {
                    n.set(n.get() + 1);
                    Ok(if n.get() == 1 {
                        active.clone()
                    } else {
                        inactive.clone()
                    })
                },
                |_| panic!()
            ),
            Ok(Outcome::Uncertain)
        );
        assert_eq!(
            execute(&j, &p, &r, || panic!(), |_| panic!()),
            Ok(Outcome::Uncertain)
        );
        let other = control(5, Op::Stop, inactive.clone());
        assert_eq!(
            execute(&j, &p, &other, || Ok(inactive.clone()), |_| panic!()),
            Ok(Outcome::Done(inactive))
        );
    }
    #[test]
    fn stale_timeout_and_desired_state_noop_fail_closed() {
        let temp = temp();
        let j = Journal::open(&temp.0, unsafe { libc::geteuid() }).unwrap();
        let p = policy();
        let inactive = obs(State::Inactive, "-", 0);
        let active = obs(State::Active, &"44".repeat(16), 10);
        let stale = control(1, Op::Start, inactive.clone());
        assert_eq!(
            execute(&j, &p, &stale, || Ok(active.clone()), |_| panic!()),
            Err("stale_precondition")
        );
        assert!(j.get(&stale.id).unwrap().is_none());
        let timeout = control(2, Op::Start, inactive.clone());
        assert_eq!(
            execute(
                &j,
                &p,
                &timeout,
                || Ok(inactive.clone()),
                |_| Err("timeout")
            ),
            Ok(Outcome::Uncertain)
        );
        assert_eq!(
            execute(&j, &p, &timeout, || panic!(), |_| panic!()),
            Ok(Outcome::Uncertain)
        );
        let noop = control(3, Op::Start, active.clone());
        assert_eq!(
            execute(&j, &p, &noop, || Ok(active.clone()), |_| panic!()),
            Ok(Outcome::Done(active))
        );
        let bad = control(4, Op::Restart, inactive);
        assert_eq!(
            execute(&j, &p, &bad, || panic!(), |_| panic!()),
            Err("invalid_precondition")
        );
    }
}

#[cfg(test)]
mod signed_tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::{cell::Cell, fs, os::unix::fs::PermissionsExt, path::PathBuf};
    use stratum_service_lease::{hex_string, Lease};
    struct Temporary(PathBuf);
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn temp() -> Temporary {
        let path = std::env::temp_dir().join(format!(
            "stratum-signed-journal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Temporary(path)
    }
    fn setup() -> (Ed25519KeyPair, Lease, Policy) {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let lease = Lease {
            id: "11".repeat(16),
            epoch: "22".repeat(16),
            device: "pc-lab".into(),
            group: "lab".into(),
            verb: "restart".into(),
            boot: "33".repeat(16),
            state: "active".into(),
            invocation: "44".repeat(16),
            changed: 5,
            issued_at: 100,
            deadline: 190,
        };
        let spec=format!("schema\t2\nuid\t611\nunit\t{UNIT}\tstart,stop,restart\nkey\t{}\nepoch\t{}\ndevice\t{}\ngroup\t{}\nboot\t{}\nanchor\t90\t20\n",
            hex_string(key.public_key().as_ref()),lease.epoch,lease.device,lease.group,lease.boot);
        let policy = Policy::parse(spec.as_bytes()).unwrap();
        (key, lease, policy)
    }
    fn control(l: Lease, key: &Ed25519KeyPair) -> Control {
        let Request::Control(c) =
            parse_request(l.sign(key).unwrap().encode().unwrap().as_bytes()).unwrap()
        else {
            panic!()
        };
        c
    }
    fn clock() -> Result<(String, Clock)> {
        Ok((
            "33".repeat(16),
            Clock {
                unix: 101,
                boottime: 31,
            },
        ))
    }
    fn journal(temp: &Temporary) -> Journal {
        Journal::open(&temp.0, unsafe { libc::geteuid() }).unwrap()
    }
    #[test]
    fn signed_profile_no_downgrade_replay_and_exact_binding() {
        let (key, l, p) = setup();
        let path = temp();
        let j = journal(&path);
        let req = control(l.clone(), &key);
        let unsigned = Control {
            signed: None,
            ..req.clone()
        };
        assert_eq!(
            execute(&j, &p, &unsigned, clock, || panic!(), |_| panic!()),
            Err("lease_profile_denied")
        );
        let legacy =
            Policy::parse(format!("schema\t1\nuid\t611\nunit\t{UNIT}\trestart\n").as_bytes())
                .unwrap();
        assert_eq!(
            execute(&j, &legacy, &req, clock, || panic!(), |_| panic!()),
            Err("lease_profile_denied")
        );
        let wrong = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        assert!(execute(
            &j,
            &p,
            &control(l.clone(), &wrong),
            clock,
            || panic!(),
            |_| panic!()
        )
        .is_err());
        let mut other = l.clone();
        other.epoch = "aa".repeat(16);
        assert!(execute(
            &j,
            &p,
            &control(other, &key),
            clock,
            || panic!(),
            |_| panic!()
        )
        .is_err());
        assert!(j.get(&l.id).unwrap().is_none());
        let after = Observation {
            invocation: "55".repeat(16),
            changed: 6,
            ..req.before.clone()
        };
        let invokes = Cell::new(0);
        let result = execute(
            &j,
            &p,
            &req,
            clock,
            || {
                Ok(if invokes.get() == 0 {
                    req.before.clone()
                } else {
                    after.clone()
                })
            },
            |_| {
                invokes.set(invokes.get() + 1);
                Ok(())
            },
        );
        assert_eq!(result, Ok(Outcome::Done(after.clone())));
        assert_eq!(invokes.get(), 1);
        assert_eq!(
            execute(
                &j,
                &p,
                &req,
                clock,
                || panic!("replay observes"),
                |_| panic!("replay invokes")
            ),
            Ok(Outcome::Done(after))
        );
        let mut other = l.clone();
        other.issued_at = 101;
        other.deadline = 191;
        assert_eq!(
            execute(
                &j,
                &p,
                &control(other, &key),
                clock,
                || panic!(),
                |_| panic!()
            ),
            Err("action_id_conflict")
        );
        let expired = || {
            Ok((
                l.boot.clone(),
                Clock {
                    unix: 190,
                    boottime: 120,
                },
            ))
        };
        assert!(execute(&j, &p, &req, expired, || panic!(), |_| panic!()).is_err());
        drop(j);
        let j = journal(&path);
        assert_eq!(j.get(&l.id).unwrap().unwrap().request, req);
    }
    #[test]
    fn root_gate_after_journal_and_after_effect_fences_uncertainty() {
        let (key, l, p) = setup();
        let path = temp();
        let j = journal(&path);
        let req = control(l.clone(), &key);
        let n = Cell::new(0);
        let samples = || {
            n.set(n.get() + 1);
            if n.get() >= 3 {
                Ok((
                    l.boot.clone(),
                    Clock {
                        unix: 50,
                        boottime: 31,
                    },
                ))
            } else {
                clock()
            }
        };
        assert_eq!(
            execute(
                &j,
                &p,
                &req,
                samples,
                || Ok(req.before.clone()),
                |_| panic!("clock jumped after intent")
            ),
            Ok(Outcome::Uncertain)
        );
        assert_eq!(
            j.get(&l.id).unwrap().unwrap().outcome,
            Some(Outcome::Uncertain)
        );
        assert_eq!(
            execute(&j, &p, &req, clock, || panic!(), |_| panic!()),
            Ok(Outcome::Uncertain)
        );
        let mut next = l.clone();
        next.id = "66".repeat(16);
        let req = control(next, &key);
        let n = Cell::new(0);
        let invokes = Cell::new(0);
        let samples = || {
            n.set(n.get() + 1);
            if n.get() >= 4 {
                Ok((
                    l.boot.clone(),
                    Clock {
                        unix: 190,
                        boottime: 120,
                    },
                ))
            } else {
                clock()
            }
        };
        let after = Observation {
            invocation: "55".repeat(16),
            changed: 6,
            ..req.before.clone()
        };
        assert_eq!(
            execute(
                &j,
                &p,
                &req,
                samples,
                || Ok(if invokes.get() == 0 {
                    req.before.clone()
                } else {
                    after.clone()
                }),
                |_| {
                    invokes.set(1);
                    Ok(())
                }
            ),
            Ok(Outcome::Uncertain)
        );
        assert_eq!(invokes.get(), 1);
        assert_eq!(
            execute(&j, &p, &req, clock, || panic!(), |_| panic!()),
            Ok(Outcome::Uncertain)
        );
    }
    /// Host transport fixture supplies an exact packet from a real pinned TLS
    /// V7 server; only synthetic callbacks, never systemctl or root actions.
    #[test]
    #[ignore = "requires disposable signed HTTPS assignment fixture"]
    fn signed_http_assignment_matches_root_verifier() {
        let path =
            PathBuf::from(std::env::var_os("STRATUM_SIGNED_LEASE_FIXTURE").expect("fixture path"));
        let policy = Policy::parse(&fs::read(path.join("policy.tsv")).unwrap()).unwrap();
        let Request::Control(req) =
            parse_request(&fs::read(path.join("signed.frame")).unwrap()).unwrap()
        else {
            panic!()
        };
        let proof = req.signed.as_ref().unwrap();
        let issued = proof.lease.issued_at;
        let boot = proof.lease.boot.clone();
        let samples = || {
            Ok((
                boot.clone(),
                Clock {
                    unix: issued + 1,
                    boottime: 101,
                },
            ))
        };
        let path = temp();
        let j = journal(&path);
        let called = Cell::new(0);
        let after = Observation {
            invocation: "88".repeat(16),
            changed: req.before.changed + 1,
            ..req.before.clone()
        };
        assert_eq!(
            super::execute(
                &j,
                &policy,
                &req,
                samples,
                || Ok(if called.get() == 0 {
                    req.before.clone()
                } else {
                    after.clone()
                }),
                |_| {
                    called.set(called.get() + 1);
                    Ok(())
                }
            ),
            Ok(Outcome::Done(after.clone()))
        );
        assert_eq!(called.get(), 1);
        assert_eq!(
            super::execute(&j, &policy, &req, samples, || panic!(), |_| panic!()),
            Ok(Outcome::Done(after))
        );
    }
}
