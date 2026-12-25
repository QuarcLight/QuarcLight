#![forbid(unsafe_code)]
//! The dependency-free foundation for QuarcLight.
//!
//! No game runtime, authentication, file storage or networking is implemented here.

/// Version of this development workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Status of this scaffold, not a health check of any Minecraft installation.
pub fn project_status() -> &'static str {
    "stage: scaffold\ngame launch: not implemented\nauthentication: not implemented\ninstance storage: not implemented\nWorldGit: not implemented"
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
