use super::*;
use sha1::{Digest, Sha1};
const ID: &str = "11111111-1111-4111-8111-111111111111";
const OP: &str = "22222222-2222-4222-8222-222222222222";
const DATA: &[u8] = b"synthetic";
fn rev(n: &str) -> RevisionId {
    RevisionId::parse(&n.repeat(64)).unwrap()
}
fn input() -> InstallIntent {
    InstallIntent {
        instance: InstanceId::parse(ID).unwrap(),
        operation: OperationId::parse(OP).unwrap(),
        base: rev("a"),
        game: GameVersion::Vanilla1211,
        runtime: RuntimeId::Delta21,
        target: Target::WindowsX64,
        provider: Provider::Fixture,
    }
}
fn fixture(java: u8) -> (Vec<u8>, Vec<u8>) {
    let hash = format!("{:x}", Sha1::digest(DATA));
    let d=serde_json::json!({"id":"1.21.1","type":"release","minimumLauncherVersion":21,"javaVersion":{"majorVersion":java,"component":"java-runtime-delta"},"downloads":{"client":{"sha1":hash,"size":DATA.len(),"url":format!("https://piston-data.mojang.com/v1/objects/{hash}/client.jar")}}}).to_string();
    pair(d)
}
fn pair(d: String) -> (Vec<u8>, Vec<u8>) {
    let sha = format!("{:x}", Sha1::digest(d.as_bytes()));
    let m=serde_json::json!({"versions":[{"id":"1.21.1","type":"release","sha1":sha,"url":format!("https://piston-meta.mojang.com/v1/packages/{sha}/1.21.1.json")}]}).to_string();
    (m.into_bytes(), d.into_bytes())
}
fn planned() -> Core {
    let (m, d) = fixture(21);
    Core::plan(input(), &m, &d).unwrap()
}
#[test]
fn scoped_plan_and_errors() {
    use ErrorKind::*;
    for (i, err) in [
        Platform,
        Provider,
        Version,
        Metadata,
        Stale,
        State,
        Integrity,
        Unsupported,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(err.code(), format!("QC{:03}", i + 1));
    }
    assert_eq!(GameVersion::parse("latest"), Err(Version));
    assert_eq!(GameVersion::parse("1.21.1").unwrap().id(), "1.21.1");
    let mut c = planned();
    assert_eq!(c.status().operation.as_str(), OP);
    assert_eq!((c.status().total, c.status().completed), (9, 0));
    assert_eq!(c.lock().intent(), &input());
    assert_eq!(
        c.lock().descriptor_sha256(),
        crate::platform::sha256(&fixture(21).1)
    );
    assert!(c.lock().artifact().url().ends_with("/client.jar"));
    assert!(!c.inspect().installation);
    let r = c.apply(&rev("a"), DATA).unwrap();
    assert_eq!(r.verified_sha256(), crate::platform::sha256(DATA));
    assert_eq!(c.recover(&rev("a"), DATA), Ok(r));
    assert_eq!(c.apply(&rev("b"), DATA), Err(Stale));
}
#[test]
fn valid_hash_cannot_override_schema() {
    let (m, d) = fixture(21);
    let mut bad: serde_json::Value = serde_json::from_slice(&m).unwrap();
    bad["versions"][0]["type"] = "snapshot".into();
    assert!(Core::plan(input(), bad.to_string().as_bytes(), &d).is_err());
    for key in [
        "type",
        "minimumLauncherVersion",
        "javaVersion",
        "inheritsFrom",
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(&d).unwrap();
        if key == "javaVersion" {
            v[key]["component"] = "other".into()
        } else {
            v[key] = serde_json::Value::Null
        }
        let (m, d) = pair(v.to_string());
        assert_eq!(Core::plan(input(), &m, &d).err(), Some(ErrorKind::Metadata));
    }
}
#[test]
fn reject_invalid_coordinates() {
    assert!(InstanceId::parse("../secret").is_err());
    assert!(OperationId::parse("token").is_err());
    assert!(RevisionId::parse(&"A".repeat(64)).is_err());
    let mut i = input();
    i.target = Target::Unsupported;
    assert_eq!(Core::validate(&i), Err(ErrorKind::Platform));
    i = input();
    i.provider = Provider::Unsupported;
    assert_eq!(Core::validate(&i), Err(ErrorKind::Provider));
    let (m, d) = fixture(17);
    assert_eq!(Core::plan(input(), &m, &d).err(), Some(ErrorKind::Metadata));
    assert_eq!(
        Core::plan(input(), b"secret", b"token")
            .err()
            .unwrap()
            .code(),
        "QC004"
    );
}
#[test]
fn offline_never_installs() {
    let (m, d) = fixture(21);
    let mut i = input();
    i.provider = Provider::MojangOffline;
    let mut c = Core::plan(i, &m, &d).unwrap();
    assert_eq!(c.apply(&rev("a"), DATA), Err(ErrorKind::Unsupported));
    assert_eq!(c.status().state, State::Planned);
    assert!(!c.inspect().launch);
}
#[test]
fn retry_requires_same_lock() {
    let mut c = planned();
    let before = c.lock().clone();
    assert_eq!(c.apply(&rev("b"), DATA), Err(ErrorKind::Stale));
    assert_eq!(c.recover(&rev("a"), DATA), Err(ErrorKind::State));
    assert_eq!(c.apply(&rev("a"), b"synthetix"), Err(ErrorKind::Integrity));
    assert_eq!(c.status().state, State::RecoveryRequired);
    assert_eq!(c.cancel(), Err(ErrorKind::State));
    assert_eq!(c.apply(&rev("a"), DATA), Err(ErrorKind::State));
    assert_eq!(c.recover(&rev("b"), DATA), Err(ErrorKind::Stale));
    let receipt = c.recover(&rev("a"), DATA).unwrap();
    assert_eq!(c.apply(&rev("a"), DATA), Ok(receipt.clone()));
    assert_eq!(c.apply(&rev("a"), b"other"), Err(ErrorKind::Integrity));
    assert_eq!(c.status().state, State::FixtureVerified);
    assert_eq!(c.status().completed, 9);
    assert_eq!(c.lock(), &before);
    assert_eq!(receipt.lock(), &before);
    assert_eq!(c.cancel(), Err(ErrorKind::State));
}
#[test]
fn cancellation_is_terminal() {
    let mut c = planned();
    c.cancel().unwrap();
    c.cancel().unwrap();
    assert_eq!(c.status().state, State::Cancelled);
    assert_eq!(c.apply(&rev("a"), DATA), Err(ErrorKind::State));
    assert_eq!(c.recover(&rev("a"), DATA), Err(ErrorKind::State));
}
