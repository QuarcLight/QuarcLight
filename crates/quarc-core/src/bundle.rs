//! Store-only public .qlworld and .qlpack archives. See ADR 0019.
use super::{
    manifest::{digest_raw, eof, exact_read, exact_write, raw_blob, ChunkManifest},
    stream_cas::{StreamBlob, MAX_BLOB_BYTES},
    tree::{TreeDescriptor, TreeKind, MAX_TREE_BYTES},
};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

const HEADER: usize = 48;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid public QLFS bundle")
}
fn header(kind: TreeKind, tree: &StreamBlob) -> io::Result<[u8; HEADER]> {
    let mut h = [0; HEADER];
    h[..8].copy_from_slice(match kind {
        TreeKind::World => b"QLWD\x01\x01\0\0",
        TreeKind::Pack => b"QLPK\x01\x01\0\0",
    });
    h[8..40].copy_from_slice(&digest_raw(tree)?);
    h[40..].copy_from_slice(&tree.size().to_be_bytes());
    Ok(h)
}
fn length(tree: &TreeDescriptor, id: &StreamBlob) -> io::Result<u64> {
    // QLTR bounds the sum of file sizes and the number and size of manifests.
    let mut size = HEADER as u64 + id.size() + tree.total_bytes();
    for node in tree.nodes() {
        for part in node.path.split('/') {
            let lower = part.to_ascii_lowercase();
            if [".qlkey", ".qlprofile", ".qlvault"]
                .iter()
                .any(|suffix| lower.ends_with(suffix))
            {
                return Err(invalid());
            }
        }
        if let Some(entry) = node.file {
            size += entry.manifest.size();
        }
    }
    if size > MAX_BLOB_BYTES {
        return Err(invalid());
    }
    Ok(size)
}
fn validate(bytes: &[u8], id: &StreamBlob) -> io::Result<()> {
    if bytes.len() as u64 != id.size() || Sha256::digest(bytes)[..] != digest_raw(id)? {
        return Err(invalid());
    }
    Ok(())
}
fn walk(
    tree: &TreeDescriptor,
    mut next: impl FnMut(&StreamBlob) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    for entry in tree.entries() {
        let bytes = next(&entry.manifest)?;
        let m = ChunkManifest::decode_trusted(&bytes[..], &entry.manifest)?;
        if m.summary().whole != entry.file {
            return Err(invalid());
        }
        let mut file = Sha256::new();
        for chunk in m.chunks() {
            file.update(next(&chunk.blob)?);
        }
        if file.finalize()[..] != digest_raw(&entry.file)? {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Supply only approved public objects. Fetch one bounded object at a time.
/// Use a fresh sink and discard partial output on any error. Flush before publication.
pub fn write_public(
    tree: &TreeDescriptor,
    mut output: impl Write,
    mut fetch: impl FnMut(&StreamBlob) -> io::Result<Vec<u8>>,
) -> io::Result<StreamBlob> {
    let mut index = vec![];
    let id = tree.encode(&mut index)?;
    let size = length(tree, &id)?;
    let mut sha = Sha256::new();
    let mut emit = |bytes: &[u8]| -> io::Result<()> {
        exact_write(&mut output, bytes)?;
        sha.update(bytes);
        Ok(())
    };
    emit(&header(tree.kind(), &id)?)?;
    emit(&index)?;
    walk(tree, |blob| {
        let bytes = fetch(blob)?;
        validate(&bytes, blob)?;
        emit(&bytes)?;
        Ok(bytes)
    })?;
    raw_blob(&sha.finalize().into(), size)
}
fn read_block(source: &mut impl Read, len: u64) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::try_from(len).map_err(|_| invalid())?];
    exact_read(source, &mut bytes)?;
    Ok(bytes)
}
fn scan(
    mut input: impl Read,
    trusted: &StreamBlob,
    kind: TreeKind,
    prior: Option<&TreeDescriptor>,
    mut accept: impl FnMut(&StreamBlob, &[u8]) -> io::Result<()>,
) -> io::Result<TreeDescriptor> {
    let mut h = [0; HEADER];
    exact_read(&mut input, &mut h)?;
    let n = u64::from_be_bytes(h[40..].try_into().unwrap());
    let id = raw_blob(h[8..40].try_into().unwrap(), n)?;
    if h != header(kind, &id)? || n > MAX_TREE_BYTES || HEADER as u64 + n > trusted.size() {
        return Err(invalid());
    }
    let index = read_block(&mut input, n)?;
    let tree = TreeDescriptor::decode_trusted(&index[..], &id, kind)?;
    if length(&tree, &id)? != trusted.size() || prior.is_some_and(|p| p != &tree) {
        return Err(invalid());
    }
    let mut sha = Sha256::new();
    sha.update(h);
    sha.update(index);
    walk(&tree, |blob| {
        let bytes = read_block(&mut input, blob.size())?;
        validate(&bytes, blob)?;
        sha.update(&bytes);
        accept(blob, &bytes)?;
        Ok(bytes)
    })?;
    eof(&mut input)?;
    if sha.finalize()[..] != digest_raw(trusted)? {
        return Err(invalid());
    }
    Ok(tree)
}
/// Verify the complete stream without writes. Obtain the digest, size and kind independently.
pub fn preview(
    input: impl Read,
    trusted: &StreamBlob,
    kind: TreeKind,
) -> io::Result<TreeDescriptor> {
    scan(input, trusted, kind, None, |_, _| Ok(()))
}

#[cfg(windows)]
use super::{
    stream_cas::StreamingCas,
    tree::{self, RestoreError, RestoreOutcome},
};
#[cfg(windows)]
fn ingest(
    mut input: impl Read + io::Seek,
    trusted: &StreamBlob,
    kind: TreeKind,
    store: &StreamingCas,
) -> io::Result<TreeDescriptor> {
    let tree = preview(&mut input, trusted, kind)?;
    input.rewind()?;
    // Rebind the tree before any write. Each accepted object must match its
    // verified parent even if the source changed between reads.
    scan(input, trusted, kind, Some(&tree), |blob, bytes| {
        store.put_verified_public(bytes, blob)?;
        Ok(())
    })
}

/// Import approved public content from offset zero into a new child of a trusted
/// NTFS parent. Verified public objects can remain cached after failure.
/// Preserve the anchor for explicit recovery of an interrupted publication.
#[cfg(windows)]
pub fn import_public(
    input: impl Read + io::Seek,
    trusted: &StreamBlob,
    kind: TreeKind,
    store: &StreamingCas,
    root: &std::path::Path,
    leaf: &str,
) -> Result<RestoreOutcome, RestoreError> {
    crate::safe_io::storage_leaf(leaf).map_err(RestoreError::NotCommitted)?;
    let tree = ingest(input, trusted, kind, store).map_err(RestoreError::NotCommitted)?;
    tree::restore::restore_descriptor_with(store, &tree, root, leaf, |_, _| Ok(()))
}

#[cfg(test)]
#[path = "bundle_tests.rs"]
mod tests;
