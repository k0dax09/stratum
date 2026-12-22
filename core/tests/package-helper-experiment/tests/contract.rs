use stratum_package_helper_experiment::{authorize, parse_policy, parse_request};
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
fn policy() -> String { format!("fixture\t1.0-alt1\tfixture-1.0-alt1.noarch.rpm\t{DIGEST}\t{FP}\n") }
#[test] fn exact_match_only() {
    let p = parse_policy(policy().as_bytes()).unwrap();
    let r = parse_request(b"install-exact\tfixture\t1.0-alt1\n").unwrap();
    let a = authorize(&p, &r).unwrap();
    assert_eq!(a.artifact, "fixture-1.0-alt1.noarch.rpm");
    assert_eq!(a.digest, DIGEST);
    assert_eq!(a.fingerprint, FP);
    for raw in [b"install-exact\tfixture\t1.0-alt2\n".as_slice(), b"install-exact\tother\t1.0-alt1\n".as_slice()] {
        assert!(authorize(&p, &parse_request(raw).unwrap()).is_err());
    }
}
#[test] fn reject_more_than_one_request_and_oversize() {
    assert!(parse_request(b"install-exact\tfixture\t1.0-alt1\ninstall-exact\tfixture\t1.0-alt1\n").is_err());
    assert!(parse_request(&vec![b'a';513]).is_err());
    assert!(parse_request(b"install-exact\tfixture\t1.0-alt1").is_err());
}
#[test] fn reject_nonliteral_or_untyped_requests() {
    for raw in ["exec\tfixture\t1.0-alt1\n", "install-exact\t--config\t1\n", "install-exact\tfoo+\t1\n", "install-exact\tfoo/bar\t1\n", "install-exact\tfixture\t=1\n", "install-exact\tfixture\t1 --force\n", "install-exact\tfixture\t1\tother\n", "install-exact\tfixture\t1\r\n"] {
        assert!(parse_request(raw.as_bytes()).is_err(), "{raw:?}");
    }
}
#[test] fn policy_rejects_duplicate_ambiguous_or_path_traversal() {
    let p=policy();
    assert!(parse_policy(format!("{p}{p}").as_bytes()).is_err());
    for s in [p.replace("fixture-1.0-alt1.noarch.rpm", "../package.rpm"), p.replace(DIGEST, "not-a-digest"), p.replace(FP, "short"), p.replace("1.0-alt1\t", "*\t"), format!("{p}unknown\n")] {
        assert!(parse_policy(s.as_bytes()).is_err());
    }
}
#[test] fn peer_uid_must_match_service_identity() {
    use stratum_package_helper_experiment::check_peer_uid;
    assert!(check_peer_uid(1001,1001).is_ok());
    assert!(check_peer_uid(1002,1001).is_err());
    assert!(check_peer_uid(0,1001).is_err());
}

const SNAP: &str = "1234567890abcdef1234567890abcdef";
const BASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn update_permit() -> String { format!("fixture\t1.0-alt1\t2.0-alt1\tfixture-2.0-alt1.noarch.rpm\t{DIGEST}\t{FP}\t{SNAP}\t{BASE}\n") }
#[test] fn update_requires_matching_local_permit_and_snapshot_receipt() {
    use stratum_package_helper_experiment::{parse_update_request,parse_update_permit,authorize_update};
    let permit=parse_update_permit(update_permit().as_bytes()).unwrap();
    let request=parse_update_request(format!("update-exact\tfixture\t1.0-alt1\t2.0-alt1\t{SNAP}\n").as_bytes()).unwrap();
    let receipt=format!("{SNAP}\t{BASE}\n");
    assert_eq!(authorize_update(&permit,&request,Some(receipt.as_bytes())).unwrap().version,"2.0-alt1");
    assert_eq!(authorize_update(&permit,&request,None).unwrap_err(),"snapshot_required");
    assert_eq!(authorize_update(&permit,&request,Some(format!("{SNAP}\t{DIGEST}\n").as_bytes())).unwrap_err(),"snapshot_mismatch");
    let wrong=parse_update_request(format!("update-exact\tfixture\t1.0-alt1\t3.0-alt1\t{SNAP}\n").as_bytes()).unwrap();
    assert_eq!(authorize_update(&permit,&wrong,Some(receipt.as_bytes())).unwrap_err(),"not_approved");
}
#[test] fn update_rejects_untyped_or_ambiguous_fields() {
    use stratum_package_helper_experiment::{parse_update_request,parse_update_permit};
    for raw in [format!("update-exact\tfixture\t1.0-alt1\t1.0-alt1\t{SNAP}\n"), format!("update-exact\tfixture\t1\t--force\t{SNAP}\n"),format!("update-exact\tfixture\t1\t2\t../snapshot\n"),format!("update-exact\tfixture\t1\t2\t{SNAP}\nextra\n")] {
        assert!(parse_update_request(raw.as_bytes()).is_err());
    }
    assert!(parse_update_permit(update_permit().replace("fixture-2.0-alt1.noarch.rpm","../payload.rpm").as_bytes()).is_err());
    assert!(parse_update_permit(update_permit().replace(BASE,"short").as_bytes()).is_err());
}
#[test] fn update_requires_exact_installed_source_or_idempotent_target() {
    use stratum_package_helper_experiment::{parse_update_request,update_current,UpdateDecision};
    let r=parse_update_request(format!("update-exact\tfixture\t1.0-alt1\t2.0-alt1\t{SNAP}\n").as_bytes()).unwrap();
    assert_eq!(update_current(&r,Some("1.0-alt1")).unwrap(),UpdateDecision::Apply);
    assert_eq!(update_current(&r,Some("2.0-alt1")).unwrap(),UpdateDecision::Already);
    assert!(update_current(&r,None).is_err());
    assert!(update_current(&r,Some("3.0-alt1")).is_err());
}
