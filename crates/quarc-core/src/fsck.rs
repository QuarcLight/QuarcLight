//! Read-only public CAS consistency and reachability audit.
//!
//! The caller must keep all writers quiescent and supply independently
//! trusted roots. This report is not an authorization or a deletion plan:
//! in-flight operations and other roots can reference unreferenced objects.
use super::{
    chunk_engine::{copy_chunked_verified, ChunkedObject},
    manifest::ChunkManifest,
    stream_cas::{StreamBlob, StreamingCas, MAX_BLOB_BYTES},
    tree::{TreeDescriptor, TreeKind},
    worldgit::{WorldCheckpoint, WorldJournal},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

pub const MAX_OBJECTS: usize = 100_000;
pub const MAX_EDGES: u64 = 1_000_000;
pub const MAX_ROOTS: usize = 1024;
pub const MAX_RECONSTRUCTED_BYTES: u64 = MAX_EDGES * super::chunk_engine::MAX_CHUNK as u64;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_objects: usize,
    pub max_bytes: u64,
    pub max_edges: u64,
    /// Independently bound logical file bytes checked across distinct QLMFs.
    /// Repeated chunk occurrences count each time; repeated QLMF references do not.
    pub max_reconstructed_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_objects: MAX_OBJECTS,
            max_bytes: 1024 * 1024 * 1024 * 1024,
            max_edges: MAX_EDGES,
            max_reconstructed_bytes: MAX_RECONSTRUCTED_BYTES,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Root<'a> {
    /// An explicitly retained raw object (no inferred outgoing links).
    Leaf { descriptor: &'a StreamBlob },
    /// A trusted QLMF and all of its referenced chunks.
    Manifest { descriptor: &'a StreamBlob },
    Tree {
        descriptor: &'a StreamBlob,
        kind: TreeKind,
    },
    World {
        journal: &'a Path,
        checkpoint: &'a WorldCheckpoint,
    },
}

#[derive(Debug)]
pub struct Report {
    pub objects: usize,
    pub bytes: u64,
    pub referenced: usize,
    /// Logical bytes of successfully verified distinct QLMFs, not disk I/O.
    pub reconstructed_bytes: u64,
    /// CAS stages plus unresolved stage entries per supplied World journal root.
    pub stages: usize,
    pub(crate) inventory_digest: [u8; 32],
    pub(crate) reachable_digest: [u8; 32],
    /// Verified objects not reached by the supplied roots. Not proof of
    /// garbage, not safe to delete, even when this list appears complete.
    pub unreferenced: Vec<StreamBlob>,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "public CAS audit mismatch or limit",
    )
}
fn context(e: io::Error, what: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}
fn bounded_metadata(size: u64, limit: u64) -> io::Result<()> {
    if size > limit {
        return Err(invalid());
    }
    Ok(())
}
struct Graph<'a> {
    store: &'a StreamingCas,
    inventory: &'a BTreeMap<String, StreamBlob>,
    marked: BTreeSet<String>,
    trees: BTreeMap<String, TreeKind>,
    manifests: BTreeMap<String, StreamBlob>,
    remaining_edges: u64,
    remaining_reconstruction: u64,
}
impl Graph<'_> {
    fn mark(&mut self, descriptor: &StreamBlob) -> io::Result<()> {
        self.remaining_edges = self.remaining_edges.checked_sub(1).ok_or_else(invalid)?;
        if self.inventory.get(descriptor.digest()) != Some(descriptor) {
            return Err(context(invalid(), descriptor.digest()));
        }
        self.marked.insert(descriptor.digest().to_owned());
        Ok(())
    }

    fn tree(&mut self, descriptor: &StreamBlob, kind: TreeKind) -> io::Result<()> {
        self.mark(descriptor)?;
        if let Some(old) = self.trees.get(descriptor.digest()) {
            return if *old == kind { Ok(()) } else { Err(invalid()) };
        }
        let mut bytes = Vec::new();
        bounded_metadata(descriptor.size(), super::tree::MAX_TREE_BYTES)?;
        self.store.copy_verified(descriptor, &mut bytes)?;
        let tree = TreeDescriptor::decode_trusted(&bytes[..], descriptor, kind)?;
        for entry in tree.entries() {
            self.manifest(&entry.manifest, Some(&entry.file))?;
        }
        self.trees.insert(descriptor.digest().to_owned(), kind);
        Ok(())
    }

    fn manifest(
        &mut self,
        descriptor: &StreamBlob,
        expected: Option<&StreamBlob>,
    ) -> io::Result<()> {
        self.mark(descriptor)?;
        if let Some(whole) = self.manifests.get(descriptor.digest()) {
            if expected.is_some_and(|value| value != whole) {
                return Err(invalid());
            }
            return Ok(());
        }
        bounded_metadata(descriptor.size(), super::manifest::MAX_MANIFEST_BYTES)?;
        let mut encoded = Vec::new();
        self.store.copy_verified(descriptor, &mut encoded)?;
        let manifest = ChunkManifest::decode_trusted(&encoded[..], descriptor)?;
        if expected.is_some_and(|value| value != &manifest.summary().whole) {
            return Err(invalid());
        }
        // The unique physical inventory can be much smaller than logical
        // reconstruction work. Reserve before re-reading chunks for reconstruction.
        self.remaining_reconstruction = self
            .remaining_reconstruction
            .checked_sub(manifest.summary().whole.size())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "public CAS reconstruction budget exceeded",
                )
            })?;
        for chunk in manifest.chunks() {
            self.mark(&chunk.blob)?;
        }
        let object =
            ChunkedObject::from_parts(manifest.summary().clone(), manifest.chunks().to_vec())?;
        copy_chunked_verified(self.store, &object, io::sink())?;
        self.manifests.insert(
            descriptor.digest().to_owned(),
            manifest.summary().whole.clone(),
        );
        Ok(())
    }
}

/// Verify every canonical stored object (even if not referenced), then
/// verify the supplied graph and all historical snapshots for anchored
/// WorldGit journals. Any mismatch, I/O error or budget exhaustion fails
/// closed without producing a report. Never writes or removes data.
pub fn audit(store: &StreamingCas, roots: &[Root<'_>], limits: Limits) -> io::Result<Report> {
    audit_with(store, roots, limits, |_| Ok(()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Inventory,
    Complete,
}

fn audit_with(
    store: &StreamingCas,
    roots: &[Root<'_>],
    limits: Limits,
    mut hook: impl FnMut(Phase) -> io::Result<()>,
) -> io::Result<Report> {
    if limits.max_objects > MAX_OBJECTS
        || limits.max_edges > MAX_EDGES
        || limits.max_reconstructed_bytes > MAX_RECONSTRUCTED_BYTES
        || limits.max_bytes > MAX_BLOB_BYTES * MAX_OBJECTS as u64
        || roots.len() > MAX_ROOTS
    {
        return Err(invalid());
    }
    let (inventory, mut stages, bytes) =
        store.audit_inventory(limits.max_objects, limits.max_bytes)?;
    hook(Phase::Inventory)?;
    let mut graph = Graph {
        store,
        inventory: &inventory,
        marked: BTreeSet::new(),
        trees: BTreeMap::new(),
        manifests: BTreeMap::new(),
        remaining_edges: limits.max_edges,
        remaining_reconstruction: limits.max_reconstructed_bytes,
    };
    for root in roots {
        match root {
            Root::Leaf { descriptor } => graph.mark(descriptor)?,
            Root::Manifest { descriptor } => graph.manifest(descriptor, None)?,
            Root::Tree { descriptor, kind } => graph.tree(descriptor, *kind)?,
            Root::World {
                journal,
                checkpoint,
            } => {
                let j = WorldJournal::open(store, journal)?;
                if checkpoint.generation() > graph.remaining_edges {
                    return Err(invalid());
                }
                let (history, unresolved) = j.history_with_stages(checkpoint)?;
                stages = stages.checked_add(unresolved).ok_or_else(invalid)?;
                for snapshot in history {
                    graph.mark(&snapshot.encode(io::sink())?)?;
                    graph.tree(snapshot.tree(), TreeKind::World)?;
                }
            }
        }
    }
    let unreferenced = inventory
        .iter()
        .filter(|(digest, _)| !graph.marked.contains(*digest))
        .map(|(_, object)| object.clone())
        .collect();
    let fingerprint = |domain: &[u8], marked_only: bool| -> io::Result<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(domain);
        let count = if marked_only {
            graph.marked.len()
        } else {
            inventory.len()
        };
        h.update((count as u64).to_be_bytes());
        for (digest, descriptor) in &inventory {
            if !marked_only || graph.marked.contains(digest) {
                h.update(super::manifest::digest_raw(descriptor)?);
                h.update(descriptor.size().to_be_bytes());
            }
        }
        Ok(h.finalize().into())
    };
    let inventory_digest = fingerprint(b"QLFS:GC:inventory:v1\0", false)?;
    let reachable_digest = fingerprint(b"QLFS:GC:reachable:v1\0", true)?;
    hook(Phase::Complete)?;
    Ok(Report {
        objects: inventory.len(),
        bytes,
        referenced: graph.marked.len(),
        reconstructed_bytes: limits.max_reconstructed_bytes - graph.remaining_reconstruction,
        stages,
        inventory_digest,
        reachable_digest,
        unreferenced,
    })
}

#[cfg(test)]
#[path = "fsck_tests.rs"]
mod tests;
