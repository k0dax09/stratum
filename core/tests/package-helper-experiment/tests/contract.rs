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
