//! Minimal canonical signed authorization codec. No IO, network, database,
//! execution, TLS roots or credential tokens. Both signer and root helper
//! compile exactly these bytes.
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};

pub const UNIT: &str = "stratum-service-control-fixture.service";
pub const LEASE_SECONDS: i64 = 90;
pub const MAX_FRAME: usize = 768;
const DOMAIN: &[u8] = b"STRATUM-SERVICE-LEASE-V1\0";
pub type Result<T> = std::result::Result<T, &'static str>;

pub fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("invalid_hex");
    }
    let mut bytes = [0; N];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| "invalid_hex")?;
    }
    Ok(bytes)
}
pub fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn hex_id(value: &str) -> bool {
    hex::<16>(value).is_ok_and(|v| v != [0; 16])
}
pub fn identifier(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn number<T: std::str::FromStr + ToString>(v: &str) -> Result<T> {
    let n: T = v.parse().map_err(|_| "invalid_number")?;
    if n.to_string() != v {
        return Err("invalid_number");
    }
    Ok(n)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lease {
    pub id: String,
    pub epoch: String,
    pub device: String,
    pub group: String,
    pub verb: String,
    pub boot: String,
    pub state: String,
    // Canonical '-' denotes no invocation; only inactive can omit.
    pub invocation: String,
    pub changed: u64,
    pub issued_at: i64,
    pub deadline: i64,
}
impl Lease {
    pub fn valid(&self) -> bool {
        hex_id(&self.id)
            && hex_id(&self.epoch)
            && identifier(&self.device)
            && identifier(&self.group)
            && matches!(self.verb.as_str(), "start" | "stop" | "restart")
            && hex_id(&self.boot)
            && matches!(self.state.as_str(), "active" | "inactive")
            && (hex_id(&self.invocation) || (self.state == "inactive" && self.invocation == "-"))
            && (self.verb != "restart" || self.state == "active")
            && self.changed > 0
            && self.issued_at >= 0
            && self.deadline.checked_sub(self.issued_at) == Some(LEASE_SECONDS)
    }
    fn payload(&self) -> Result<String> {
        if !self.valid() {
            return Err("invalid_lease");
        }
        Ok(format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.epoch,
            self.device,
            self.group,
            UNIT,
            self.verb,
            self.boot,
            self.state,
            self.invocation,
            self.changed,
            self.issued_at,
            self.deadline
        ))
    }
    fn message(&self) -> Result<Vec<u8>> {
        let payload = self.payload()?;
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(payload.as_bytes());
        bytes.push(b'\n');
        Ok(bytes)
    }
    pub fn sign(self, key: &Ed25519KeyPair) -> Result<SignedLease> {
        let signature = key.sign(&self.message()?);
        Ok(SignedLease {
            lease: self,
            signature: signature
                .as_ref()
                .try_into()
                .map_err(|_| "invalid_signature")?,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedLease {
    pub lease: Lease,
    pub signature: [u8; 64],
}
impl SignedLease {
    pub fn encode(&self) -> Result<String> {
        let frame = format!(
            "control-signed-v1\t{}\t{}\n",
            self.lease.payload()?,
            hex_string(&self.signature)
        );
        if frame.len() > MAX_FRAME {
            return Err("oversized_lease");
        }
        Ok(frame)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_FRAME {
            return Err("oversized_lease");
        }
        let body = std::str::from_utf8(raw)
            .map_err(|_| "invalid_lease")?
            .strip_suffix('\n')
            .ok_or("invalid_lease")?;
        let fields: Vec<_> = body.split('\t').collect();
        let ["control-signed-v1", id, epoch, device, group, unit, verb, boot, state, invocation, changed, issued, deadline, sig] =
            fields.as_slice()
        else {
            return Err("invalid_lease");
        };
        if *unit != UNIT {
            return Err("invalid_lease");
        }
        let lease = Lease {
            id: (*id).into(),
            epoch: (*epoch).into(),
            device: (*device).into(),
            group: (*group).into(),
            verb: (*verb).into(),
            boot: (*boot).into(),
            state: (*state).into(),
            invocation: (*invocation).into(),
            changed: number(changed)?,
            issued_at: number(issued)?,
            deadline: number(deadline)?,
        };
        let value = Self {
            lease,
            signature: hex(sig)?,
        };
        if value.encode()?.as_bytes() != raw {
            return Err("invalid_lease");
        }
        Ok(value)
    }
    pub fn verify_signature(&self, public_key: &[u8; 32]) -> Result<()> {
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&self.lease.message()?, &self.signature)
            .map_err(|_| "invalid_lease_signature")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scope {
    pub key: [u8; 32],
    pub epoch: String,
    pub device: String,
    pub group: String,
    pub boot: String,
    // Root-trusted local same-boot realtime and boottime anchors.
    pub anchor_unix: i64,
    pub anchor_boottime: i64,
}
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub unix: i64,
    pub boottime: i64,
}
impl Scope {
    pub fn valid(&self) -> bool {
        self.key != [0; 32]
            && hex_id(&self.epoch)
            && identifier(&self.device)
            && identifier(&self.group)
            && hex_id(&self.boot)
            && self.anchor_unix >= 0
            && self.anchor_boottime >= 0
    }
    /// Verify before intent and immediately before invoke. The caller
    /// independently samples root real and boot clocks and actual boot ID.
    /// No grace after expiry; reserve caller-specified positive budget.
    pub fn authorize(
        &self,
        signed: &SignedLease,
        current_boot: &str,
        clock: Clock,
        reserve: i64,
    ) -> Result<()> {
        if !self.valid()
            || reserve < 0
            || signed.lease.epoch != self.epoch
            || signed.lease.device != self.device
            || signed.lease.group != self.group
            || signed.lease.boot != self.boot
            || current_boot != self.boot
        {
            return Err("lease_scope_denied");
        }
        signed.verify_signature(&self.key)?;
        let elapsed = clock
            .boottime
            .checked_sub(self.anchor_boottime)
            .filter(|n| *n >= 0)
            .ok_or("lease_clock_denied")?;
        let expected = self
            .anchor_unix
            .checked_add(elapsed)
            .ok_or("lease_clock_denied")?;
        if clock.unix < 0 || expected.abs_diff(clock.unix) > 2 {
            return Err("lease_clock_denied");
        }
        // Direct realtime determines whether an issue is in the future;
        // the independently anchored boot clock rejects drift. Use the
        // larger projected/direct time plus safety margin for expiry.
        // Integer anchor rounding must not reject an actual current second.
        let early = clock.unix;
        let late = expected
            .max(clock.unix)
            .checked_add(2)
            .ok_or("lease_clock_denied")?;
        if signed.lease.issued_at > early
            || late.checked_add(reserve).ok_or("lease_clock_denied")? >= signed.lease.deadline
        {
            return Err("lease_expired_or_future");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;
    fn sample() -> (Ed25519KeyPair, Lease, Scope) {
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
            changed: 10,
            issued_at: 100,
            deadline: 190,
        };
        let scope = Scope {
            key: key.public_key().as_ref().try_into().unwrap(),
            epoch: lease.epoch.clone(),
            device: lease.device.clone(),
            group: lease.group.clone(),
            boot: lease.boot.clone(),
            anchor_unix: 90,
            anchor_boottime: 20,
        };
        (key, lease, scope)
    }
    #[test]
    fn strict_canonical_signed_fields_are_bound() {
        let (key, l, scope) = sample();
        let signed = l.clone().sign(&key).unwrap();
        let encoded = signed.encode().unwrap();
        assert_eq!(SignedLease::parse(encoded.as_bytes()).unwrap(), signed);
        assert!(scope
            .authorize(
                &signed,
                &l.boot,
                Clock {
                    unix: 101,
                    boottime: 31
                },
                20
            )
            .is_ok());
        for (i, replacement) in [
            (1, "55".repeat(16)),
            (2, "66".repeat(16)),
            (3, "other".into()),
            (4, "different".into()),
            (5, "sshd.service".into()),
            (6, "stop".into()),
            (7, "77".repeat(16)),
            (8, "inactive".into()),
            (9, "88".repeat(16)),
            (10, "11".into()),
            (11, "101".into()),
            (12, "191".into()),
            (13, "00".repeat(64)),
        ] {
            let mut parts: Vec<String> = encoded
                .trim_end_matches('\n')
                .split('\t')
                .map(str::to_owned)
                .collect();
            parts[i] = replacement;
            let modified = format!("{}\n", parts.join("\t"));
            if let Ok(parsed) = SignedLease::parse(modified.as_bytes()) {
                assert!(parsed.verify_signature(&scope.key).is_err(), "field {i}");
            }
        }
        let wrong = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        assert!(l
            .clone()
            .sign(&wrong)
            .unwrap()
            .verify_signature(&scope.key)
            .is_err());
        for x in [
            encoded.replace("\t10\t", "\t010\t"),
            encoded.replace("\t100\t", "\t+100\t"),
            encoded.replace("control-signed-v1", "control"),
            encoded.clone() + "extra\n",
            encoded.trim_end().into(),
        ] {
            assert!(SignedLease::parse(x.as_bytes()).is_err());
        }
    }
    #[test]
    fn valid_signature_does_not_authorize_wrong_scope_or_clock() {
        let (key, l, scope) = sample();
        let signed = l.clone().sign(&key).unwrap();
        assert!(scope
            .authorize(
                &signed,
                &l.boot,
                Clock {
                    unix: 100,
                    boottime: 29
                },
                20
            )
            .is_ok());
        for (unix, boottime, reserve) in [
            (99, 29, 0),
            (190, 110, 0),
            (185, 115, 5),
            (120, 31, 0),
            (101, 19, 0),
        ] {
            assert!(scope
                .authorize(&signed, &l.boot, Clock { unix, boottime }, reserve)
                .is_err());
        }
        let mut wrong_device = l.clone();
        wrong_device.device = "other".into();
        let mut wrong_boot = l.clone();
        wrong_boot.boot = "aa".repeat(16);
        let mut wrong_epoch = l.clone();
        wrong_epoch.epoch = "bb".repeat(16);
        for other in [wrong_device, wrong_boot, wrong_epoch] {
            assert!(scope
                .authorize(
                    &other.sign(&key).unwrap(),
                    &l.boot,
                    Clock {
                        unix: 101,
                        boottime: 31
                    },
                    20
                )
                .is_err());
        }
        let mut changed = l.clone();
        changed.epoch = "aa".repeat(16);
        assert!(scope
            .authorize(
                &changed.sign(&key).unwrap(),
                &l.boot,
                Clock {
                    unix: 101,
                    boottime: 31
                },
                20
            )
            .is_err());
        let mut changed = l.clone();
        changed.group = "other".into();
        assert!(scope
            .authorize(
                &changed.sign(&key).unwrap(),
                &l.boot,
                Clock {
                    unix: 101,
                    boottime: 31
                },
                20
            )
            .is_err());
        assert!(scope
            .authorize(
                &signed,
                &"aa".repeat(16),
                Clock {
                    unix: 101,
                    boottime: 31
                },
                20
            )
            .is_err());
    }
}
