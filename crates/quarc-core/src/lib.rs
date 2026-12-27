#![deny(unsafe_code)]
//! The Rust foundation for QuarcLight.
//!
//! Local instances, identity and QLFS storage.

pub mod envelope;
mod platform;
pub mod profile;
pub mod qlfs;
pub mod vault;

/// Version of this development workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Status of this scaffold, not a health check of any Minecraft installation.
pub fn project_status() -> &'static str {
    "stage: scaffold\ngame launch: not implemented\nauthentication: not implemented\ninstance storage: local create/list/inspect\nWorldGit: experimental public-world API (Windows)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_compiled_from_package_metadata() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn status_identifies_scaffold_only() {
        assert!(project_status().contains("stage: scaffold"));
        assert!(project_status().contains("game launch: not implemented"));
    }
}
mod safe_io;

pub mod contracts;
pub mod metadata;
