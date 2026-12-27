#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::process::ExitCode;

const HELP: &str = "QuarcLight development scaffold\n\nUsage: quarc [help|version|status]\n  help, --help, -h       Show this help\n  version, --version, -V Show workspace version\n  status                 Show implemented project stage\n  profile create ROOT NAME VERSION LOADER JAVA_MAJOR MIN_MIB MAX_MIB\n  profile list ROOT\n  profile inspect ROOT UUID\n  profile validate ROOT UUID\n  metadata plan ROOT VERSION (offline, no authorization)";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Status,
}

fn parse(args: &[OsString]) -> Option<Command> {
    match args {
        [] => Some(Command::Help),
        [arg] => match arg.to_str() {
            Some("help" | "--help" | "-h") => Some(Command::Help),
            Some("version" | "--version" | "-V") => Some(Command::Version),
            Some("status") => Some(Command::Status),
            _ => None,
        },
        _ => None,
    }
}

fn profiles(args: &[OsString]) -> std::io::Result<()> {
    use quarc_core::profile::{inspect, list, register, validate};
    use std::io::{Error, ErrorKind};
    use std::path::Path;

    let usage = || Error::new(ErrorKind::InvalidInput, "invalid arguments");
    let [action, root, rest @ ..] = args else {
        return Err(usage());
    };
    let root = Path::new(root);
    let fields = rest
        .iter()
        .map(|arg| arg.to_str().ok_or_else(usage))
        .collect::<Result<Vec<_>, _>>()?;
    match (action.to_str(), fields.as_slice()) {
        (Some("create"), fields) if fields.len() == 6 => {
            let profile = register(root, fields, |id, event| eprintln!("{id} {event:?}"))?;
            println!("Created {}", profile.id());
        }
        (Some("list"), []) => {
            for (id, result) in list(root)? {
                match result {
                    Ok(profile) => println!("{id} {} configured", profile.name()),
                    Err(err) => println!("{id} unavailable {:?}", err.kind()),
                }
            }
        }
        (Some("validate"), [id]) => {
            validate(root, id)?;
            println!("Valid local record (configured only)");
        }
        (Some("inspect"), [id]) => {
            let profile = inspect(root, id)?;
            print!("{}", profile.record());
            println!("directory: {}", profile.directory().display());
        }
        _ => return Err(usage()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    if args.first().and_then(|a| a.to_str()) == Some("metadata") {
        let args: Vec<_> = args[1..].iter().map(|v| v.to_str()).collect();
        let [Some("plan"), Some(root), Some(version)] = args.as_slice() else {
            return ExitCode::from(2);
        };
        return match quarc_core::metadata::offline_plan(std::path::Path::new(root), version) {
            Ok(plan) => {
                println!("{}", plan.to_json());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Metadata error ({:?})", e.kind());
                ExitCode::FAILURE
            }
        };
    }
    if args.first().and_then(|a| a.to_str()) == Some("identity") {
        let Some(fields) = args[1..]
            .iter()
            .map(|a| a.to_str())
            .collect::<Option<Vec<_>>>()
        else {
            return ExitCode::from(2);
        };
        return match quarc_core::qlfs::execute(&fields) {
            Ok(value) => {
                println!("{value}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Identity error ({:?})", e.kind());
                ExitCode::FAILURE
            }
        };
    }
    if args.first().and_then(|s| s.to_str()) == Some("profile") {
        return match profiles(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!(
                    "Profile operation failed ({:?}). See quarc help.",
                    error.kind()
                );
                ExitCode::FAILURE
            }
        };
    }

    match parse(&args) {
        Some(Command::Help) => println!(
            "{HELP}\n{}\n{}",
            quarc_core::qlfs::HELP,
            quarc_core::qlfs::ref2::HELP
        ),
        Some(Command::Version) => println!("QuarcLight {}", quarc_core::VERSION),
        Some(Command::Status) => println!("{}", quarc_core::project_status()),
        None => {
            eprintln!("Unknown command or arguments. Run quarc --help.");
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_extra_arguments() {
        let args = [OsString::from("status"), OsString::from("--unknown")];
        assert_eq!(parse(&args), None);
    }

    #[test]
    fn parser_accepts_version_alias() {
        assert_eq!(parse(&[OsString::from("-V")]), Some(Command::Version));
    }

    #[test]
    fn parser_defaults_to_help() {
        assert_eq!(parse(&[]), Some(Command::Help));
    }
}
