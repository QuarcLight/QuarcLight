//! Metadata-only operations over a trusted public WorldGit history.
use crate::qlfs::{
    snapshot::{visit_chain, Snapshot},
    stream_cas::StreamBlob,
    tree::{TreeDescriptor, TreeKind, TreeNode},
};
use std::{cmp::Ordering, io};

/// Return the verified QLSP ancestry newest first. Fetch each fixed-size
/// record once. No entries escape if any link fails verification.
/// The caller must retain the expected head independently. Tree and file
/// availability require separate checks.
pub fn history(
    world: &str,
    head: &StreamBlob,
    mut fetch: impl FnMut(&StreamBlob) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<Snapshot>> {
    let mut records = Vec::new();
    visit_chain(
        world,
        head,
        |id| {
            fetch(id)?
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData.into())
        },
        |record| records.push(record.clone()),
    )?;
    Ok(records)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added { path: String },
    Removed { path: String },
    Modified { path: String },
    DirectoryAdded { path: String },
    DirectoryRemoved { path: String },
}

fn folded(path: &str) -> impl Iterator<Item = u8> + '_ {
    path.as_bytes().iter().map(u8::to_ascii_lowercase)
}

/// Compare World QLTRs in canonical ASCII-folded order. Rechunking alone
/// does not change a file. A spelling-only rename removes the old path and
/// adds the new one. This comparison does not read file contents.
pub fn diff(before: &TreeDescriptor, after: &TreeDescriptor) -> io::Result<Vec<Change>> {
    if before.kind() != TreeKind::World || after.kind() != TreeKind::World {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected two World trees",
        ));
    }
    let (a_nodes, b_nodes) = (before.nodes(), after.nodes());
    let (mut old, mut new) = (a_nodes.as_slice(), b_nodes.as_slice());
    let mut changes = Vec::new();
    let removed = |node: &TreeNode<'_>| {
        let path = node.path.to_owned();
        if node.file.is_some() {
            Change::Removed { path }
        } else {
            Change::DirectoryRemoved { path }
        }
    };
    let added = |node: &TreeNode<'_>| {
        let path = node.path.to_owned();
        if node.file.is_some() {
            Change::Added { path }
        } else {
            Change::DirectoryAdded { path }
        }
    };
    while let (Some((a, rest_a)), Some((b, rest_b))) = (old.split_first(), new.split_first()) {
        match folded(a.path).cmp(folded(b.path)) {
            Ordering::Less => {
                changes.push(removed(a));
                old = rest_a;
            }
            Ordering::Greater => {
                changes.push(added(b));
                new = rest_b;
            }
            Ordering::Equal => {
                if a.path != b.path || a.file.is_some() != b.file.is_some() {
                    changes.push(removed(a));
                    changes.push(added(b));
                } else if a
                    .file
                    .zip(b.file)
                    .is_some_and(|(old, new)| old.file != new.file)
                {
                    changes.push(Change::Modified {
                        path: a.path.to_owned(),
                    });
                }
                old = rest_a;
                new = rest_b;
            }
        }
    }
    changes.extend(old.iter().map(removed));
    changes.extend(new.iter().map(added));
    Ok(changes)
}

#[cfg(test)]
#[path = "world_history_tests.rs"]
mod tests;
