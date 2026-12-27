//! Heuristic CI guard. Never echo matched bytes or untrusted paths.
#![forbid(unsafe_code)]
use std::{fs, path::Path, process::Command};

fn forbidden(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.split('/').any(|part| part == ".qlprivate-v1") {
        return true;
    }
    let file = n.rsplit('/').next().unwrap_or("");
    matches!(
        file,
        "bot-token.xml" | "config.local.json" | "credentials.json" | "token.json"
    ) || (file.starts_with(".env") && file != ".env.example")
        || [
            ".pem",
            ".p12",
            ".pfx",
            ".key",
            ".qlkey",
            ".jks",
            ".keystore",
            ".har",
        ]
        .iter()
        .any(|s| file.ends_with(s))
}
fn suspicious(bytes: &[u8]) -> bool {
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    for w in bytes.split(|b| !word(b)) {
        if (w.len() >= 29 && w.starts_with(b"gh") && b"pousr".contains(&w[2]) && w[3] == b'_')
            || (w.len() >= 41 && w.starts_with(b"github_pat_"))
            || (w.len() == 20
                && (w.starts_with(b"AKIA") || w.starts_with(b"ASIA"))
                && w.iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        {
            return true;
        }
    }
    for line in bytes.split(|b| *b == b'\n') {
        if line.windows(11).any(|s| s == b"-----BEGIN ")
            && line.windows(16).any(|s| s == b"PRIVATE KEY-----")
        {
            return true;
        }
    }
    for w in bytes.split(|b| !(word(b) || matches!(b, b'-' | b'.'))) {
        let mut lengths = w.split(|b| *b == b'.').map(<[u8]>::len);
        let mut a = lengths.next().unwrap_or(0);
        let mut b = lengths.next().unwrap_or(0);
        for c in lengths {
            if a >= 20 && b >= 6 && c >= 25 {
                return true;
            }
            a = b;
            b = c;
        }
    }
    false
}
fn main() -> Result<(), &'static str> {
    let list = Command::new("git")
        .args(["ls-files", "-z"])
        .output()
        .map_err(|_| "git unavailable")?;
    if !list.status.success() {
        return Err("cannot enumerate files");
    }
    for path in list.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()) {
        let name = std::str::from_utf8(path).map_err(|_| "invalid path")?;
        if forbidden(name)
            || !Path::new(name)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
        {
            return Err("forbidden file");
        }
        if suspicious(&fs::read(name).map_err(|_| "unreadable file")?) {
            return Err("possible credential");
        }
    }
    Ok(())
}

#[test]
fn canaries() {
    for sample in [
        format!("ghp_{}", "a".repeat(25)),
        format!("github_pat_{}", "z".repeat(30)),
        format!("ASIA{}", "9".repeat(16)),
        format!("-----{} RSA PRIVATE KEY-----", "BEGIN"),
        format!("{}.{}.{}", "a".repeat(20), "b".repeat(6), "c".repeat(25)),
    ] {
        assert!(suspicious(sample.as_bytes()))
    }
    assert!(forbidden("folder/.env.local") && forbidden("folder/X.PFX"));
    assert!(
        forbidden("vault/test.qlkey"),
        "vault records must never be committed"
    );
    assert!(!forbidden(".env.example") && !suspicious(b"ordinary text"));
}

#[test]
fn private_world_namespace_never_enters_repository() {
    for path in [
        ".qlprivate-v1/data",
        "cache/.QLPRIVATE-V1/nested/opaque.bin",
    ] {
        assert!(
            forbidden(path),
            "private world namespace must never be committed"
        );
    }
    assert!(!forbidden("docs/qlprivate-v1.md"));
}
