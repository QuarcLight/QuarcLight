use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quarc"))
        .args(args)
        .output()
        .expect("development CLI should start")
}

#[test]
fn version_reports_workspace_version() {
    let result = run(&["--version"]);
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        concat!("QuarcLight ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn status_does_not_claim_launcher_is_implemented() {
    let result = run(&["status"]);
    assert!(result.status.success());
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(output.contains("stage: scaffold"));
    assert!(output.contains("game launch: not implemented"));
}

#[test]
fn invalid_arguments_fail_without_echoing_user_input() {
    let result = run(&["unexpected-value"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains("Unknown command or arguments."));
    assert!(!error.contains("unexpected-value"));
}

#[test]
fn help_lists_supported_commands() {
    let result = run(&[]);
    assert!(result.status.success());
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(output.contains("status"));
    assert!(output.contains("version"));
}

#[test]
fn profile_lifecycle() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let root =
        std::env::temp_dir().join(format!("quarc-{}-{}", std::process::id(), nonce.as_nanos()));
    fs::create_dir(&root).unwrap();
    let call = |action: &str, fields: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_quarc"))
            .args(["profile", action])
            .arg(&root)
            .args(fields)
            .output()
            .unwrap()
    };
    fs::write(root.join(".pending-0-1"), "partial").unwrap();
    let empty = call("list", &[]);
    assert!(empty.status.success() && empty.stdout.is_empty());
    let fields = ["demo", "1.21.1", "vanilla", "21", "512", "2048"];
    for (index, bad) in [
        (0, "../x"),
        (0, "x:y"),
        (1, "a/b"),
        (2, "bad"),
        (3, "0"),
        (5, "128"),
    ] {
        let mut invalid = fields;
        invalid[index] = bad;
        assert!(!call("create", &invalid).status.success());
    }
    let list_ids = || {
        let result = call("list", &[]);
        assert!(result.status.success());
        String::from_utf8(result.stdout)
            .unwrap()
            .lines()
            .map(|line| line.split_whitespace().next().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let create = |input: &[&str]| {
        let before = list_ids();
        let result = call("create", input);
        assert!(result.status.success());
        let stdout = String::from_utf8(result.stdout).unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        let after = list_ids();
        let new = after.difference(&before).collect::<Vec<_>>();
        assert_eq!(new.len(), 1);
        let id = new[0].clone();
        assert!(!stdout.contains(&id), "create result must not disclose ID");
        assert!(!stderr.contains(&id), "progress log must not disclose ID");
        assert_eq!(stdout.trim(), "Created local profile");
        id
    };
    let first = create(&fields);
    let mut changed = fields;
    changed[5] = "4096";
    let second = create(&changed);
    assert_ne!(first, second);
    let listed = String::from_utf8(call("list", &[]).stdout).unwrap();
    assert_eq!(listed.lines().count(), 2);
    for (id, heap) in [(&first, "2048"), (&second, "4096")] {
        assert!(listed.contains(&format!("{id} demo configured")));
        assert!(call("validate", &[id]).status.success());
        let details = String::from_utf8(call("inspect", &[id]).stdout).unwrap();
        assert!(details.contains(&format!("QL2 {id} demo 1.21.1 vanilla 21 512 {heap} ")));
        assert!(details.contains(&format!("game-{id}")));
    }
    for bad in ["../x", "C:\\test", "CON", "a:b", "demo"] {
        assert!(!call("inspect", &[bad]).status.success());
    }
    let path = root.join(format!("instance-{first}.ql2"));
    let original = fs::read_to_string(&path).unwrap();
    for bad in [
        "secret-canary".to_string(),
        original.replace("2048", "1024"),
        original[..original.len() - 1].to_string(),
    ] {
        fs::write(&path, bad).unwrap();
        let result = call("validate", &[&first]);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("secret-canary"));
    }
    fs::write(&path, [0xff; 1024]).unwrap();
    let listing = String::from_utf8(call("list", &[]).stdout).unwrap();
    assert!(listing.contains(&format!("{first} unavailable")));
    assert!(listing.contains(&format!("{second} demo configured")));
    assert!(call("validate", &[&second]).status.success());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(test)]
mod portable_cli {
    use std::{fs, process::Command};
    #[test]
    fn restart_and_reject_untrusted_fields() {
        let root = std::env::temp_dir().join(format!("ql-cli-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let call = |cmd: &str, fields: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_quarc"))
                .args(["identity", cmd])
                .arg(&root)
                .args(fields)
                .output()
                .unwrap()
        };
        let out = call("create", &["demo", "en"]);
        assert!(out.status.success());
        let key = String::from_utf8(out.stdout).unwrap();
        let rev = key.trim();
        let path = root.join(format!("{rev}.qlprofile"));
        let raw = fs::read_to_string(&path).unwrap();
        assert!(call("validate", &[rev]).status.success());
        let canary = "TEST_CANARY_NO_EXPORT";
        fs::write(
            &path,
            raw.replace("\"kind\"", &format!(r#""credentials":"{canary}","kind""#)),
        )
        .unwrap();
        let bad = call("inspect", &[rev]);
        assert!(!bad.status.success() && bad.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&bad.stderr).contains(canary));
        fs::remove_dir_all(root).unwrap();
    }
}
