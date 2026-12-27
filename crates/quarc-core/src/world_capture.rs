//! Bounded, read-only Windows capture of a closed public world.
use crate::{
    qlfs::{
        chunk_engine::{put_chunked_public, ChunkPolicy},
        manifest::ChunkManifest,
        stream_cas::{pump, StreamBlob, StreamingCas, MAX_BLOB_BYTES},
        tree::{TreeDescriptor, TreeEntry, TreeKind, MAX_DEPTH, MAX_PATH_BYTES},
    },
    safe_io,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Seek},
    path::Path,
};

// Hold every descendant until the comparison pass. Refuse larger sources
// instead of silently releasing handles or collecting a partial tree.
const MAX_DESCENDANTS: usize = 8192;
pub(super) const MAX_ROOT_COMPONENTS: usize = 128;
type Names = BTreeMap<String, String>;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unsupported or changing world source",
    )
}

fn names(dir: &File, limit: usize) -> io::Result<Names> {
    safe_io::check_capture_streams(dir, true)?;
    let mut names = Names::new();
    safe_io::query_names_at(dir, |raw| {
        let name = raw.to_str().ok_or_else(invalid)?;
        safe_io::storage_leaf(name)?;
        let key = name.to_ascii_lowercase();
        if names.len() >= limit
            || key == ".qlcas-v1"
            || crate::qlfs::private_world::is_reserved_name(name)
            || [".qlkey", ".qlvault", ".qlprofile"]
                .iter()
                .any(|suffix| key.ends_with(suffix))
            || names.insert(key, name.to_owned()).is_some()
        {
            return Err(invalid());
        }
        Ok(true)
    })?;
    Ok(names)
}

struct Source {
    path: String,
    file: File,
    len: u64,
}
struct Inventory {
    dirs: Vec<(File, Names)>,
    files: Vec<Source>,
    empty_dirs: Vec<String>,
    remaining: usize,
    bytes: u64,
}

impl Inventory {
    fn collect(&mut self, dir: File, prefix: &str, depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH + 1 {
            return Err(invalid());
        }
        let children = names(&dir, self.remaining)?;
        // A depth-MAX_DEPTH leaf directory can be empty but cannot contain
        // another entry. A root without level.dat is rejected below.
        if depth > MAX_DEPTH && !children.is_empty() {
            return Err(invalid());
        }
        if children.is_empty() && !prefix.is_empty() {
            self.empty_dirs
                .push(prefix.strip_suffix('/').ok_or_else(invalid)?.to_owned());
        }
        self.remaining -= children.len();
        for name in children.values() {
            let path = format!("{prefix}{name}");
            if path.len() > MAX_PATH_BYTES {
                return Err(invalid());
            }
            // Both opens use a single enumerated name relative to a pinned
            // parent. Never fall back to a path-based open on an error.
            match safe_io::reader_at(&dir, name) {
                Ok(file) => {
                    safe_io::check_capture_streams(&file, false)?;
                    let len = file.metadata()?.len();
                    self.bytes = self
                        .bytes
                        .checked_add(len)
                        .filter(|n| *n <= MAX_BLOB_BYTES)
                        .ok_or_else(invalid)?;
                    self.files.push(Source { path, file, len });
                }
                Err(error) => {
                    let child = safe_io::child_dir_at(&dir, name, false).map_err(|_| error)?;
                    self.collect(child, &format!("{path}/"), depth + 1)?;
                }
            }
        }
        self.dirs.push((dir, children));
        Ok(())
    }

    fn check(&mut self, entries: &[TreeEntry]) -> io::Result<()> {
        for (source, entry) in self.files.iter_mut().zip(entries) {
            safe_io::regular_file_key(&source.file)?;
            safe_io::check_capture_streams(&source.file, false)?;
            source.file.rewind()?;
            if pump(&source.file, io::sink(), source.len)? != entry.file {
                return Err(invalid());
            }
        }
        for (dir, expected) in &self.dirs {
            if names(dir, expected.len())? != *expected {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

/// Caller must keep the world offline and approve all content for public
/// storage. Read handles deny ordinary writers and deletion. This cannot
/// freeze a live namespace or coordinate a launcher. On failure immutable
/// public objects may remain unreferenced. This function never advances a ref.
pub fn capture_public(store: &StreamingCas, root: &Path) -> io::Result<StreamBlob> {
    capture_with(store, root, || Ok(()))
}

fn validate_capture_root(root: &Path) -> io::Result<()> {
    if root.components().count() > MAX_ROOT_COMPONENTS
        || root
            .components()
            .any(|part| part.as_os_str().eq_ignore_ascii_case(".qlcas-v1"))
    {
        return Err(invalid());
    }
    Ok(())
}

fn capture_with(
    store: &StreamingCas,
    root: &Path,
    after_read: impl FnOnce() -> io::Result<()>,
) -> io::Result<StreamBlob> {
    validate_capture_root(root)?;
    let pins = safe_io::pin(root)?;
    crate::qlfs::private_world::reject_private_ancestry(&pins)?;
    store.ensure_disjoint(&pins)?;
    let mut inventory = Inventory {
        dirs: Vec::new(),
        files: Vec::new(),
        empty_dirs: Vec::new(),
        remaining: MAX_DESCENDANTS,
        bytes: 0,
    };
    inventory.collect(pins.last().ok_or_else(invalid)?.try_clone()?, "", 1)?;
    if !inventory.files.iter().any(|f| f.path == "level.dat") {
        return Err(invalid());
    }
    let mut entries = Vec::with_capacity(inventory.files.len());
    for source in &inventory.files {
        let object = put_chunked_public(store, &source.file, ChunkPolicy::GearV1, source.len)?;
        let file = object.summary().whole.clone();
        if file.size() != source.len {
            return Err(invalid());
        }
        let manifest = ChunkManifest::new(object.summary().clone(), object.chunks().to_vec())?;
        let mut bytes = Vec::new();
        let id = manifest.encode(&mut bytes)?;
        store.put_verified_public(&bytes[..], &id)?;
        entries.push(TreeEntry {
            path: source.path.clone(),
            file,
            manifest: id,
        });
    }
    after_read()?;
    inventory.check(&entries)?;
    let tree = TreeDescriptor::new_with_empty_dirs(TreeKind::World, entries, inventory.empty_dirs)?;
    let mut bytes = Vec::new();
    let id = tree.encode(&mut bytes)?;
    store.put_verified_public(&bytes[..], &id)
}

#[cfg(test)]
#[path = "world_capture_tests.rs"]
mod tests;
