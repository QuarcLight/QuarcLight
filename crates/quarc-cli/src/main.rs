#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::process::ExitCode;

const HELP: &str = "QuarcLight development scaffold\n\nUsage: quarc [help|version|status]\n  help, --help, -h       Show this help\n  version, --version, -V Show workspace version\n  status                 Show implemented project stage";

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

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    match parse(&args) {
        Some(Command::Help) => println!("{HELP}"),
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
