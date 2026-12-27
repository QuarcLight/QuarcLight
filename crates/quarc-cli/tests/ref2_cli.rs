use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("qlfs-ref2-cli-{}-{nonce}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn call(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quarc"))
        .args(args)
        .output()
        .unwrap()
}
fn ok(args: &[&str]) -> String {
    let result = call(args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

#[test]
fn independent_ref2_tokens_cli_roundtrip_and_rollback() {
    let root = Fixture::new();
    let r = root.path().to_str().unwrap();
    let revision = ok(&["identity", "create", r, "CLI", "ru"]);
    let identity = ok(&["identity", "inspect", r, &revision]);
    let id = identity
        .split_once("\"uuid\":\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let genesis = ok(&["identity", "ref2-genesis", id]);
    let fields: Vec<_> = genesis.split_whitespace().collect();
    assert_eq!(fields.len(), 3);
    let operation = "12345678-1234-4234-8234-123456789abc";
    let before = fs::read_dir(r).unwrap().count();
    let plan = ok(&[
        "identity",
        "ref2-plan",
        r,
        id,
        fields[0],
        fields[1],
        fields[2],
        operation,
        &revision,
    ]);
    assert_eq!(fs::read_dir(r).unwrap().count(), before);
    let next: Vec<_> = plan.split_whitespace().collect();
    assert_eq!(next.len(), 3);
    assert!(!call(&[
        "identity",
        "ref2-commit",
        r,
        id,
        fields[0],
        fields[1],
        fields[2],
        operation,
        &revision,
        &"0".repeat(64)
    ])
    .status
    .success());
    assert_eq!(fs::read_dir(r).unwrap().count(), before);
    assert_eq!(
        ok(&[
            "identity",
            "ref2-commit",
            r,
            id,
            fields[0],
            fields[1],
            fields[2],
            operation,
            &revision,
            next[2]
        ]),
        plan
    );
    assert_eq!(
        ok(&["identity", "ref2-verify", r, id, next[0], next[1], next[2]]),
        plan
    );
    assert!(!call(&[
        "identity",
        "ref2-verify",
        r,
        id,
        fields[0],
        fields[1],
        fields[2]
    ])
    .status
    .success());
    assert!(!call(&["identity", "head", r, id]).status.success());
}
