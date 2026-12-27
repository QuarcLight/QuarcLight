use super::super::stream_cas::StreamingCas;
use super::*;
#[cfg(test)]
#[path = "tree_restore_tests.rs"]
mod tests;
use crate::safe_io;
use std::{fs::File, path::Path};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RestoreOutcome {
    Committed,
}
#[derive(Debug)]
pub enum RestoreError {
    NotCommitted(io::Error),
    Uncertain(io::Error),
}
impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCommitted(error) => write!(f, "tree not published: {error}"),
            Self::Uncertain(error) => write!(f, "inspect published tree before retry: {error}"),
        }
    }
}

impl std::error::Error for RestoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotCommitted(error) | Self::Uncertain(error) => Some(error),
        }
    }
}
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub(in crate::qlfs) enum Phase {
    Staged,
    FileWritten,
    Prepared,
    Published,
    Verified,
}

/// Public content only. The caller supplies an independent anchor and a
/// trusted destination parent. An uncertain publication must be inspected,
/// never rolled back or overwritten. Failed stages are retained for recovery.
/// Committed means verified visible, not durable across a machine power cut.
/// Retain the independent intent and call recover_tree after interruption.
pub fn restore_to_new_tree(
    store: &StreamingCas,
    source: impl Read,
    trusted: &StreamBlob,
    kind: TreeKind,
    root: &Path,
    leaf: &str,
) -> Result<RestoreOutcome, RestoreError> {
    restore_with(store, source, trusted, kind, root, leaf, |_, _| Ok(()))
}

fn restore_with(
    store: &StreamingCas,
    source: impl Read,
    trusted: &StreamBlob,
    kind: TreeKind,
    root: &Path,
    leaf: &str,
    hook: impl FnMut(Phase, &Path) -> io::Result<()>,
) -> Result<RestoreOutcome, RestoreError> {
    let tree = TreeDescriptor::decode_trusted(source, trusted, kind)
        .map_err(RestoreError::NotCommitted)?;
    restore_descriptor_with(store, &tree, root, leaf, hook)
}

/// Recovery of an explicitly retained, independently trusted restore intent.
/// This is not a new mutation of an already acknowledged live world. A visible
/// tree is verified without editing it; an absent tree is rebuilt from CAS.
/// No claim of provenance or ownership is made for an existing matching tree.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RecoveryOutcome {
    Rebuilt,
    ExistingVerified,
}

pub fn recover_tree(
    store: &StreamingCas,
    source: impl Read,
    trusted: &StreamBlob,
    kind: TreeKind,
    root: &Path,
    leaf: &str,
) -> Result<RecoveryOutcome, RestoreError> {
    safe_io::storage_leaf(leaf).map_err(RestoreError::NotCommitted)?;
    crate::qlfs::private_world::reject_reserved_leaf(leaf).map_err(RestoreError::NotCommitted)?;
    let tree = TreeDescriptor::decode_trusted(source, trusted, kind)
        .map_err(RestoreError::NotCommitted)?;
    let pins = safe_io::pin(root).map_err(RestoreError::Uncertain)?;
    crate::qlfs::private_world::reject_private_ancestry(&pins).map_err(RestoreError::Uncertain)?;
    let parent = pins
        .last()
        .ok_or_else(|| RestoreError::Uncertain(invalid()))?;
    match safe_io::child_dir_at(parent, leaf, false) {
        Ok(dir) => {
            let mut found = false;
            safe_io::query_names_at(parent, |name| {
                if name == std::ffi::OsStr::new(leaf) {
                    found = true;
                    return Ok(false);
                }
                Ok(true)
            })
            .map_err(RestoreError::Uncertain)?;
            if !found {
                return Err(RestoreError::Uncertain(invalid()));
            }
            verify(&dir, &tree).map_err(RestoreError::Uncertain)?;
            Ok(RecoveryOutcome::ExistingVerified)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            restore_descriptor_with(store, &tree, root, leaf, |_, _| Ok(()))?;
            Ok(RecoveryOutcome::Rebuilt)
        }
        Err(error) => Err(RestoreError::Uncertain(error)),
    }
}

pub(in crate::qlfs) fn restore_descriptor_with(
    store: &StreamingCas,
    tree: &TreeDescriptor,
    root: &Path,
    leaf: &str,
    mut hook: impl FnMut(Phase, &Path) -> io::Result<()>,
) -> Result<RestoreOutcome, RestoreError> {
    let mut published = false;
    let mut run = || -> io::Result<()> {
        safe_io::storage_leaf(leaf)?;
        crate::qlfs::private_world::reject_reserved_leaf(leaf)?;

        let pins = safe_io::pin(root)?;
        crate::qlfs::private_world::reject_private_ancestry(&pins)?;
        let parent = pins.last().ok_or_else(invalid)?;
        tree.verify_public_cas(store)?;
        let name = format!(".qltree-{}.stage", crate::platform::uuid()?);
        if name.eq_ignore_ascii_case(leaf) {
            return Err(invalid());
        }
        let stage = root.join(name);
        let proof = safe_io::private_dir(&stage)?.proof();
        // Hold the DELETE-capable handle throughout construction and rename.
        let dir = proof.publish_handle(&stage)?;
        hook(Phase::Staged, &stage)?;
        walk(
            &dir,
            &tree.nodes(),
            0,
            &mut Some((store, || hook(Phase::FileWritten, &stage))),
        )?;
        hook(Phase::Prepared, &stage)?;
        verify(&dir, tree)?;
        proof.verify_handle(&dir)?;
        safe_io::rename_at(&dir, parent, leaf)?;
        published = true;
        let dest = root.join(leaf);
        hook(Phase::Published, &dest)?;
        drop(dir);
        let final_dir = proof.pin(&dest)?;
        verify(&final_dir, tree)?;
        hook(Phase::Verified, &dest)
    };
    run().map_err(|e| {
        if published {
            RestoreError::Uncertain(e)
        } else {
            RestoreError::NotCommitted(e)
        }
    })?;
    Ok(RestoreOutcome::Committed)
}

fn verify(dir: &File, tree: &TreeDescriptor) -> io::Result<()> {
    walk(
        dir,
        &tree.nodes(),
        0,
        &mut None::<(&StreamingCas, fn() -> io::Result<()>)>,
    )
}

// Canonical QLTR order makes each directory prefix contiguous. Borrow
// subslices so a traversal retains only ancestor handles plus one file.
fn walk(
    parent: &File,
    mut entries: &[TreeNode<'_>],
    offset: usize,
    write: &mut Option<(&StreamingCas, impl FnMut() -> io::Result<()>)>,
) -> io::Result<()> {
    if write.is_none() {
        safe_io::check_capture_streams(parent, true)?;
    }
    let mut expected = BTreeSet::new();
    while let Some(entry) = entries.first() {
        let rest = &entry.path[offset..];
        if let Some((name, _)) = rest.split_once('/') {
            let next = offset + name.len() + 1;
            let prefix = &entry.path[..next];
            let count = entries
                .iter()
                .take_while(|e| e.path.starts_with(prefix))
                .count();
            let child = if write.is_some() {
                safe_io::create_dir_at(parent, name)?
            } else {
                expected.insert(name);
                safe_io::child_dir_at(parent, name, false)?
            };
            walk(&child, &entries[..count], next, write)?;
            entries = &entries[count..];
        } else if let Some(entry) = entry.file {
            if let Some((store, progress)) = write {
                let mut bytes = Vec::new();
                store.copy_verified(&entry.manifest, &mut bytes)?;
                if super::super::manifest::restore_at(
                    store,
                    &bytes[..],
                    &entry.manifest,
                    parent,
                    rest,
                )? != entry.file
                {
                    return Err(invalid());
                }
                progress()?;
            } else {
                expected.insert(rest);
                let file = safe_io::reader_at(parent, rest)?;
                safe_io::check_capture_streams(&file, false)?;
                if super::super::stream_cas::pump(file, io::sink(), entry.file.size())?
                    != entry.file
                {
                    return Err(invalid());
                }
            }
            entries = &entries[1..];
        } else {
            let child = if write.is_some() {
                safe_io::create_dir_at(parent, rest)?
            } else {
                expected.insert(rest);
                safe_io::child_dir_at(parent, rest, false)?
            };
            walk(&child, &[], 0, write)?;
            entries = &entries[1..];
        }
    }
    if write.is_none() {
        safe_io::query_names_at(parent, |name| {
            if !expected.remove(name.to_str().ok_or_else(invalid)?) {
                return Err(invalid());
            }
            Ok(true)
        })?;
        if !expected.is_empty() {
            return Err(invalid());
        }
    }
    Ok(())
}
