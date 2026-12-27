use super::*;
use crate::safe_io;
use std::{fs::File, path::PathBuf};

#[derive(Debug)]
pub enum ImportError {
    Rejected,
    Conflict,
    NotPublished(io::Error),
    Uncertain(io::Error),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rejected => "invalid profile transfer or checkpoint",
            Self::Conflict => "profile destination already exists",
            Self::NotPublished(_) => "profile import failed before publication",
            Self::Uncertain(_) => "verify the destination against the retained import plan",
        })
    }
}
impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotPublished(e) | Self::Uncertain(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Prepared,
    Staged,
    Verified,
    Published,
}

fn read_at(dir: &File, name: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    safe_io::reader_at(dir, name)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    require(bytes.len() <= 4096)?;
    Ok(bytes)
}

pub(super) fn verify_pair_at(dir: &File, owner: &str, rev: &str) -> io::Result<()> {
    validate_pair(
        &read_at(dir, &format!("{rev}.qlprofile"))?,
        &read_at(dir, &format!("{rev}.qlmanifest"))?,
        owner,
        rev,
    )?;
    Ok(())
}

impl ImportPlan {
    fn verify_files(&self, dir: &File) -> io::Result<()> {
        let expected = self.checkpoint();
        let rev = expected.target().ok_or_else(bad)?;
        let body = format!("{rev}.qlprofile");
        let manifest = format!("{rev}.qlmanifest");
        let ((commit, witness), record) = self.0.journal_files();
        let mut names = std::collections::BTreeSet::from(
            [&body, &manifest, &commit, &witness].map(String::as_str),
        );
        safe_io::query_names_at(dir, |name| {
            require(names.remove(name.to_str().ok_or_else(bad)?))?;
            Ok(true)
        })?;
        require(names.is_empty())?;
        verify_pair_at(dir, expected.owner(), rev)?;
        for name in [commit, witness] {
            require(read_at(dir, &name)? == record.as_bytes())?;
        }
        Ok(())
    }

    /// Read-only confirmation of this exact initial import, before later edits.
    /// Missing or divergent state never triggers automatic reconstruction.
    pub fn verify_import(&self, parent: &Path, intended: &ref2::Checkpoint) -> io::Result<PathBuf> {
        require(self.checkpoint() == intended)?;
        let _pins = safe_io::pin(parent)?;
        let dest = parent.join(intended.owner());
        let guard = safe_io::pin_private_dir(&dest)?;
        let dir = guard.proof().pin(&dest)?;
        self.verify_files(&dir)?;
        ref2::verify(&dest, intended)?;
        Ok(dest)
    }

    /// Import into a new UUID directory under a trusted, application-owned parent.
    /// A conflict never replaces an existing identity, even on an exact retry.
    pub fn import(
        &self,
        parent: &Path,
        blob: &[u8],
        password: &Password,
        intended: &ref2::Checkpoint,
    ) -> Result<PathBuf, ImportError> {
        if intended != self.checkpoint() {
            return Err(ImportError::Rejected);
        }
        let rev = intended.target().ok_or(ImportError::Rejected)?;
        let pair = decrypt_pair(blob, intended.owner(), rev, password)
            .map_err(|_| ImportError::Rejected)?;
        self.publish(parent, &pair, |_, _| Ok(()))
    }

    pub(super) fn publish(
        &self,
        parent: &Path,
        pair: &(Identity, Option<Profile>),
        mut hook: impl FnMut(Phase, &Path) -> io::Result<()>,
    ) -> Result<PathBuf, ImportError> {
        let intended = self.checkpoint();
        let dest = parent.join(intended.owner());
        let mut published = false;
        let mut run = || -> io::Result<()> {
            let pins = safe_io::pin(parent)?;
            let directory = pins.last().ok_or_else(bad)?;
            if dest.try_exists()? {
                return Err(ErrorKind::AlreadyExists.into());
            }
            let stage = parent.join(format!(".{}.pending", uuid()?));
            let guard = safe_io::private_dir(&stage)?;
            let proof = guard.proof();
            hook(Phase::Prepared, &stage)?;
            let rev = save(&stage, &pair.0, pair.1.as_ref())?;
            require(Some(rev.as_str()) == intended.target())?;
            hook(Phase::Staged, &stage)?;
            ref2::commit(&stage, &self.0, intended)?;
            hook(Phase::Verified, &stage)?;
            drop(guard);
            let handle = proof.publish_handle(&stage)?;
            self.verify_files(&handle)?;
            proof.verify_handle(&handle)?;
            safe_io::rename_at(&handle, directory, intended.owner())?;
            published = true;
            hook(Phase::Published, &dest)?;
            drop(handle);
            let final_dir = proof.pin(&dest)?;
            self.verify_files(&final_dir)?;
            ref2::verify(&dest, intended)?;
            Ok(())
        };
        match run() {
            Ok(()) => Ok(dest),
            Err(e) if published => Err(ImportError::Uncertain(e)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(ImportError::Conflict),
            Err(e) => Err(ImportError::NotPublished(e)),
        }
    }
}
