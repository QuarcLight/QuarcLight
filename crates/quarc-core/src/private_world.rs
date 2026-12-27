//! Private-world namespace boundary; no payload API until encryption is verified.
const ROOT_NAME: &str = ".qlprivate-v1";

pub(crate) fn is_reserved_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(ROOT_NAME)
}

#[cfg(windows)]
mod windows {
    use super::ROOT_NAME;
    use crate::{
        qlfs::{stream_cas::StreamingCas, worldgit},
        safe_io,
    };
    use std::{fs::File, io, path::Path};

    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "QLFS private world namespace boundary",
        )
    }

    // Compare actual opened directory identities, not only path spelling.
    // For every pinned parent-child edge, check whether the child is the
    // parent's reserved private namespace. Absence is the only ignored error.
    pub(crate) fn reject_private_ancestry(pins: &[File]) -> io::Result<()> {
        for pair in pins.windows(2) {
            let reserved = match safe_io::child_dir_at(&pair[0], ROOT_NAME, false) {
                Ok(dir) => dir,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if safe_io::directory_key(&reserved)? == safe_io::directory_key(&pair[1])? {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub(crate) fn reject_reserved_leaf(leaf: &str) -> io::Result<()> {
        if super::is_reserved_name(leaf) {
            return Err(invalid());
        }
        Ok(())
    }

    // Hold parent pins until the caller's public journal creation returns.
    pub(crate) fn pin_public_parent(path: &Path) -> io::Result<Vec<File>> {
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?;
        reject_reserved_leaf(leaf)?;
        let pins = safe_io::pin(path.parent().ok_or_else(invalid)?)?;
        reject_private_ancestry(&pins)?;
        Ok(pins)
    }

    fn contains_root(pins: &[File], root: [u32; 3]) -> io::Result<bool> {
        for dir in pins {
            if safe_io::directory_key(dir)? == root {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A pinned, owner-only private namespace, kept apart from public CAS
    /// and the caller's key-record root. This is NOT a private object store,
    /// does not grant access to any world and does not expose a public blob ID.
    pub struct PrivateWorldRoot<'a> {
        _public: &'a StreamingCas,
        _vault_pins: Vec<File>,
        _root_pins: Vec<File>,
        _private: safe_io::PrivateStage,
        handle: File,
        proof: safe_io::StageProof,
    }

    impl<'a> PrivateWorldRoot<'a> {
        /// Create only the reserved child under an explicitly selected parent.
        /// Invalid role relationships are rejected before any directory creation.
        pub fn create(parent: &Path, public: &'a StreamingCas, vault: &Path) -> io::Result<Self> {
            Self::open_inner(parent, public, vault, true)
        }

        /// Reopen an existing exact owner-only namespace; never silently repair ACL.
        pub fn open(parent: &Path, public: &'a StreamingCas, vault: &Path) -> io::Result<Self> {
            Self::open_inner(parent, public, vault, false)
        }

        fn open_inner(
            parent: &Path,
            public: &'a StreamingCas,
            vault: &Path,
            create: bool,
        ) -> io::Result<Self> {
            let parent_pins = safe_io::pin(parent)?;
            reject_private_ancestry(&parent_pins)?;
            let vault_pins = safe_io::pin(vault)?;
            reject_private_ancestry(&vault_pins)?;
            public.ensure_disjoint(&vault_pins)?;
            let vault_key = safe_io::directory_key(vault_pins.last().ok_or_else(invalid)?)?;
            if contains_root(&parent_pins, vault_key)?
                || contains_root(&parent_pins, public.root_key()?)?
            {
                return Err(invalid());
            }
            let path = parent.join(ROOT_NAME);
            let private = if create {
                safe_io::private_dir(&path)?
            } else {
                safe_io::pin_private_dir(&path)?
            };
            let proof = private.proof();
            let handle = proof.pin(&path)?;
            let root_pins = safe_io::pin(&path)?;
            let root_key = safe_io::directory_key(root_pins.last().ok_or_else(invalid)?)?;
            if safe_io::directory_key(&handle)? != root_key {
                return Err(invalid());
            }
            public.ensure_disjoint(&root_pins)?;
            worldgit::disjoint(&vault_pins, &root_pins)?;
            let root = Self {
                _public: public,
                _vault_pins: vault_pins,
                _root_pins: root_pins,
                _private: private,
                handle,
                proof,
            };
            root.validate()?;
            Ok(root)
        }

        /// Recheck the exact owner/DACL, native directory identity and absence
        /// of named streams. Call again before admitting any future private I/O.
        pub fn validate(&self) -> io::Result<()> {
            self.proof.verify_handle(&self.handle)?;
            safe_io::check_capture_streams(&self.handle, true)
        }
    }
}

#[cfg(windows)]
pub use windows::PrivateWorldRoot;
#[cfg(windows)]
pub(crate) use windows::{pin_public_parent, reject_private_ancestry, reject_reserved_leaf};
#[cfg(all(windows, test))]
#[path = "private_world_tests.rs"]
mod tests;
