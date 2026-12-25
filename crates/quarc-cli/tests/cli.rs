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
