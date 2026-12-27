//! QLTR v1/v2 canonical public-content tree descriptor.
use super::stream_cas::{StreamBlob, MAX_BLOB_BYTES};
use std::io::{self, ErrorKind, Read, Write};
pub const HEADER_BYTES: usize = 20;
pub const TRAILER_BYTES: usize = 32;
pub const RECORD_BYTES: usize = 78;
pub const MAX_PATH_BYTES: usize = 240;
pub const MAX_DEPTH: usize = 32;
pub const MAX_ENTRIES: usize = 100_000;
pub const MAX_TREE_BYTES: u64 =
    (HEADER_BYTES + TRAILER_BYTES + MAX_ENTRIES * (RECORD_BYTES + MAX_PATH_BYTES)) as u64;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeKind {
    World,
    Pack,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeEntry {
    pub path: String,
    pub file: StreamBlob,
    pub manifest: StreamBlob,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeDescriptor {
    kind: TreeKind,
    entries: Vec<TreeEntry>,
    empty_dirs: Vec<String>,
    total: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct TreeNode<'a> {
    pub(crate) path: &'a str,
    pub(crate) file: Option<&'a TreeEntry>,
}

use super::chunk_engine::{MAX_CHUNK, MIN_CHUNK};
use super::manifest::{
    digest_raw, eof, exact_read, exact_write, raw_blob, ChunkManifest, MAX_MANIFEST_BYTES,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid QLTR tree")
}
fn path_key(path: &str) -> io::Result<String> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES || !path.is_ascii() {
        return Err(invalid());
    }
    let mut depth = 0usize;
    for component in path.split('/') {
        depth += 1;
        if depth > MAX_DEPTH {
            return Err(invalid());
        }
        if crate::qlfs::private_world::is_reserved_name(component) {
            return Err(invalid());
        }
        crate::safe_io::storage_leaf(component).map_err(|_| invalid())?;
    }
    Ok(path.to_ascii_lowercase())
}
fn validate_file_reference(entry: &TreeEntry) -> io::Result<()> {
    let size = entry.file.size();
    if size == 0 && entry.file.digest() != EMPTY_SHA {
        return Err(invalid());
    }
    let manifest_size = entry.manifest.size();
    if !(84..=MAX_MANIFEST_BYTES).contains(&manifest_size) || (manifest_size - 84) % 36 != 0 {
        return Err(invalid());
    }
    let count = (manifest_size - 84) / 36;
    if count < size.div_ceil(MAX_CHUNK as u64) || count > size.div_ceil(MIN_CHUNK as u64) {
        return Err(invalid());
    }
    Ok(())
}
fn same_parent_spelling(previous: &str, current: &str) -> bool {
    let previous = previous.rsplit_once('/').map_or("", |(p, _)| p);
    let current = current.rsplit_once('/').map_or("", |(p, _)| p);
    for (a, b) in previous.split('/').zip(current.split('/')) {
        if !a.eq_ignore_ascii_case(b) {
            break;
        }
        if a != b {
            return false;
        }
    }
    true
}
fn check_limits(count: usize, total: u64) -> io::Result<()> {
    if count > MAX_ENTRIES || total > MAX_BLOB_BYTES {
        return Err(invalid());
    }
    Ok(())
}
fn encoded_bounds(count: usize) -> io::Result<(u64, u64)> {
    check_limits(count, 0)?;
    let minimum = (HEADER_BYTES + TRAILER_BYTES + count * (RECORD_BYTES + 1)) as u64;
    let maximum = (HEADER_BYTES + TRAILER_BYTES + count * (RECORD_BYTES + MAX_PATH_BYTES)) as u64;
    Ok((minimum, maximum))
}
fn validate_sorted(entries: &[TreeNode<'_>]) -> io::Result<u64> {
    check_limits(entries.len(), 0)?;
    let mut keys = BTreeSet::new();
    let mut total = 0u64;
    let mut previous: Option<&str> = None;
    for entry in entries {
        let key = path_key(entry.path)?;
        if keys.last().is_some_and(|previous| previous >= &key) {
            return Err(invalid());
        }
        if previous.is_some_and(|p| !same_parent_spelling(p, entry.path)) {
            return Err(invalid());
        }
        previous = Some(entry.path);
        keys.insert(key);
        if let Some(file) = entry.file {
            validate_file_reference(file)?;
            total = total
                .checked_add(file.file.size())
                .filter(|n| *n <= MAX_BLOB_BYTES)
                .ok_or_else(invalid)?;
        }
    }
    // A file and any of its parent paths cannot both be file entries; do not
    // depend on the conflicting keys being adjacent in the sorted sequence.
    for key in &keys {
        let mut rest = key.as_str();
        while let Some((parent, _)) = rest.rsplit_once('/') {
            if keys.contains(parent) {
                return Err(invalid());
            }
            rest = parent;
        }
    }
    Ok(total)
}
fn encoded_size(entries: &[TreeNode<'_>]) -> io::Result<u64> {
    entries
        .iter()
        .try_fold((HEADER_BYTES + TRAILER_BYTES) as u64, |n, item| {
            n.checked_add((RECORD_BYTES + item.path.len()) as u64)
                .filter(|x| *x <= MAX_TREE_BYTES)
                .ok_or_else(invalid)
        })
}
fn header(kind: TreeKind, count: usize, total: u64) -> io::Result<[u8; HEADER_BYTES]> {
    check_limits(count, total)?;
    let mut h = [0u8; HEADER_BYTES];
    h[..4].copy_from_slice(b"QLTR");
    h[4] = 1;
    h[5] = match kind {
        TreeKind::World => 1,
        TreeKind::Pack => 2,
    };
    h[8..12].copy_from_slice(&(u32::try_from(count).map_err(|_| invalid())?).to_be_bytes());
    h[12..20].copy_from_slice(&total.to_be_bytes());
    Ok(h)
}
fn parse_header(h: &[u8; HEADER_BYTES]) -> io::Result<(TreeKind, usize, u64)> {
    if &h[..4] != b"QLTR" || !matches!(h[4], 1 | 2) || h[6] != 0 || h[7] != 0 {
        return Err(invalid());
    }
    let kind = match h[5] {
        1 => TreeKind::World,
        2 => TreeKind::Pack,
        _ => return Err(invalid()),
    };
    let count = u32::from_be_bytes(h[8..12].try_into().map_err(|_| invalid())?) as usize;
    let total = u64::from_be_bytes(h[12..20].try_into().map_err(|_| invalid())?);
    check_limits(count, total)?;
    Ok((kind, count, total))
}
impl TreeDescriptor {
    /// Sort a caller-supplied set by the portable ASCII-casefolded path.
    /// The decoder does not sort: noncanonical on-disk order is rejected.
    pub fn new(kind: TreeKind, entries: Vec<TreeEntry>) -> io::Result<Self> {
        Self::new_with_empty_dirs(kind, entries, Vec::new())
    }

    /// Empty directory records are leaf paths; ancestors are implicit.
    /// File-only descriptors retain the exact v1 serialization.
    pub fn new_with_empty_dirs(
        kind: TreeKind,
        mut entries: Vec<TreeEntry>,
        mut empty_dirs: Vec<String>,
    ) -> io::Result<Self> {
        check_limits(
            entries
                .len()
                .checked_add(empty_dirs.len())
                .ok_or_else(invalid)?,
            0,
        )?;
        for e in &entries {
            path_key(&e.path)?;
        }
        for path in &empty_dirs {
            path_key(path)?;
        }
        entries.sort_by_cached_key(|e| e.path.to_ascii_lowercase());
        empty_dirs.sort_by_cached_key(|path| path.to_ascii_lowercase());
        let mut tree = Self {
            kind,
            entries,
            empty_dirs,
            total: 0,
        };
        tree.total = validate_sorted(&tree.nodes())?;
        Ok(tree)
    }

    pub fn empty_directories(&self) -> &[String] {
        &self.empty_dirs
    }

    pub(crate) fn nodes(&self) -> Vec<TreeNode<'_>> {
        let mut nodes: Vec<_> = self
            .entries
            .iter()
            .map(|entry| TreeNode {
                path: &entry.path,
                file: Some(entry),
            })
            .collect();
        nodes.extend(
            self.empty_dirs
                .iter()
                .map(|path| TreeNode { path, file: None }),
        );
        if !self.empty_dirs.is_empty() {
            nodes.sort_by_cached_key(|node| node.path.to_ascii_lowercase());
        }
        nodes
    }
    pub fn entries(&self) -> &[TreeEntry] {
        &self.entries
    }
    pub fn kind(&self) -> TreeKind {
        self.kind
    }
    pub fn total_bytes(&self) -> u64 {
        self.total
    }
    /// Encode canonical bytes; the returned descriptor includes the trailer.
    /// On I/O failure the caller's output may be partial.
    pub fn encode(&self, mut out: impl Write) -> io::Result<StreamBlob> {
        let nodes = self.nodes();
        let size = encoded_size(&nodes)?;
        let mut h = header(self.kind, nodes.len(), self.total)?;
        if !self.empty_dirs.is_empty() {
            h[4] = 2;
        }
        let mut sha = Sha256::new();
        exact_write(&mut out, &h)?;
        sha.update(h);
        for node in nodes {
            let path = node.path.as_bytes();
            let len = u16::try_from(path.len())
                .map_err(|_| invalid())?
                .to_be_bytes();
            exact_write(&mut out, &len)?;
            sha.update(len);
            exact_write(&mut out, path)?;
            sha.update(path);
            let mut record = [0u8; RECORD_BYTES - 2];
            if let Some(entry) = node.file {
                record[..32].copy_from_slice(&digest_raw(&entry.file)?);
                record[32..40].copy_from_slice(&entry.file.size().to_be_bytes());
                record[40..72].copy_from_slice(&digest_raw(&entry.manifest)?);
                record[72..76].copy_from_slice(
                    &u32::try_from(entry.manifest.size())
                        .map_err(|_| invalid())?
                        .to_be_bytes(),
                );
            }
            exact_write(&mut out, &record)?;
            sha.update(record);
        }
        let trailer = sha.clone().finalize();
        exact_write(&mut out, &trailer)?;
        sha.update(trailer);
        StreamBlob::from_parts(&format!("{:x}", sha.finalize()), size)
    }
    /// Structural validity and self-checksum only, not authentication.
    pub fn decode_checked(source: impl Read) -> io::Result<Self> {
        Self::decode(source, None)
    }
    /// Expected kind, whole encoded size and digest must come from a trusted source.
    pub fn decode_trusted(
        source: impl Read,
        expected: &StreamBlob,
        kind: TreeKind,
    ) -> io::Result<Self> {
        if !((HEADER_BYTES + TRAILER_BYTES) as u64..=MAX_TREE_BYTES).contains(&expected.size()) {
            return Err(invalid());
        }
        Self::decode(source, Some((expected, kind)))
    }
    fn decode(
        mut source: impl Read,
        expected: Option<(&StreamBlob, TreeKind)>,
    ) -> io::Result<Self> {
        let mut h = [0u8; HEADER_BYTES];
        exact_read(&mut source, &mut h)?;
        let (kind, count, total) = parse_header(&h)?;
        let (minimum, maximum) = encoded_bounds(count)?;
        if expected.is_some_and(|(e, k)| kind != k || !(minimum..=maximum).contains(&e.size())) {
            return Err(invalid());
        }
        let mut sha = Sha256::new();
        sha.update(h);
        let mut entries = Vec::new();
        let mut empty_dirs = Vec::new();
        let mut previous_key = None;
        let mut size = (HEADER_BYTES + TRAILER_BYTES) as u64;
        let mut sum = 0u64;
        for _ in 0..count {
            let mut len = [0; 2];
            exact_read(&mut source, &mut len)?;
            sha.update(len);
            let n = u16::from_be_bytes(len) as usize;
            if n == 0 || n > MAX_PATH_BYTES {
                return Err(invalid());
            }
            size = size
                .checked_add((RECORD_BYTES + n) as u64)
                .filter(|s| *s <= MAX_TREE_BYTES)
                .ok_or_else(invalid)?;
            if expected.is_some_and(|(e, _)| size > e.size()) {
                return Err(invalid());
            }
            let mut path = [0u8; MAX_PATH_BYTES];
            exact_read(&mut source, &mut path[..n])?;
            sha.update(&path[..n]);
            let path = std::str::from_utf8(&path[..n])
                .map_err(|_| invalid())?
                .to_owned();
            let key = path_key(&path)?;
            if previous_key.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(invalid());
            }
            previous_key = Some(key);
            let mut record = [0u8; RECORD_BYTES - 2];
            exact_read(&mut source, &mut record)?;
            sha.update(record);
            if h[4] == 2 && record == [0; RECORD_BYTES - 2] {
                empty_dirs.push(path);
                continue;
            }
            let file_size = u64::from_be_bytes(record[32..40].try_into().map_err(|_| invalid())?);
            let manifest_size =
                u32::from_be_bytes(record[72..76].try_into().map_err(|_| invalid())?) as u64;
            let file = raw_blob(record[..32].try_into().map_err(|_| invalid())?, file_size)?;
            let manifest = raw_blob(
                record[40..72].try_into().map_err(|_| invalid())?,
                manifest_size,
            )?;
            let entry = TreeEntry {
                path,
                file,
                manifest,
            };
            validate_file_reference(&entry)?;
            sum = sum
                .checked_add(file_size)
                .filter(|x| *x <= total)
                .ok_or_else(invalid)?;
            entries.push(entry);
        }
        let mut trailer = [0; TRAILER_BYTES];
        exact_read(&mut source, &mut trailer)?;
        let hash: [u8; 32] = sha.clone().finalize().into();
        if hash != trailer {
            return Err(invalid());
        }
        eof(&mut source)?;
        sha.update(trailer);
        let actual = StreamBlob::from_parts(&format!("{:x}", sha.finalize()), size)?;
        if expected.is_some_and(|(e, _)| *e != actual) {
            return Err(invalid());
        }
        let tree = Self {
            kind,
            entries,
            empty_dirs,
            total,
        };
        if (h[4] == 2 && tree.empty_dirs.is_empty()) || validate_sorted(&tree.nodes())? != total {
            return Err(invalid());
        }
        Ok(tree)
    }
    /// Check every child QLMF against the exact declared manifest descriptor
    /// and whole-file identity. The callback supplies bytes, not a path.
    /// This does not authenticate an untrusted root or materialize files.
    pub fn verify_references<R: Read>(
        &self,
        mut fetch: impl FnMut(&StreamBlob) -> io::Result<R>,
    ) -> io::Result<()> {
        for entry in &self.entries {
            let manifest = ChunkManifest::decode_trusted(fetch(&entry.manifest)?, &entry.manifest)?;
            if manifest.summary().whole != entry.file {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
impl TreeDescriptor {
    /// Resolve each QLMF descriptor and verify the entire referenced public
    /// file against its declared SHA-256 and byte length, with no output.
    /// Root authenticity is the caller's responsibility; use decode_trusted.
    pub fn verify_public_cas(&self, store: &super::stream_cas::StreamingCas) -> io::Result<()> {
        use super::chunk_engine::{copy_chunked_verified, ChunkedObject};
        for entry in &self.entries {
            // Size already bounded by reference validation. Only one QLMF
            // and its checked chunk index are held at a time.
            let mut bytes = Vec::new();
            store.copy_verified(&entry.manifest, &mut bytes)?;
            let manifest = ChunkManifest::decode_trusted(&bytes[..], &entry.manifest)?;
            if manifest.summary().whole != entry.file {
                return Err(invalid());
            }
            let obj =
                ChunkedObject::from_parts(manifest.summary().clone(), manifest.chunks().to_vec())?;
            copy_chunked_verified(store, &obj, io::sink())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qlfs::{
        chunk_engine::{chunk_stream, ChunkPolicy},
        manifest::ChunkManifest,
    };
    use sha2::{Digest, Sha256};
    pub(super) fn entry(path: &str, data: &[u8]) -> (TreeEntry, Vec<u8>) {
        let mut chunks = Vec::new();
        let summary = chunk_stream(data, ChunkPolicy::FixedV1, data.len() as u64, |c, _| {
            chunks.push(c.clone());
            Ok(())
        })
        .unwrap();
        let file = summary.whole.clone();
        let m = ChunkManifest::new(summary, chunks).unwrap();
        let mut bytes = Vec::new();
        let manifest = m.encode(&mut bytes).unwrap();
        (
            TreeEntry {
                path: path.into(),
                file,
                manifest,
            },
            bytes,
        )
    }
    fn serialize(tree: &TreeDescriptor) -> (Vec<u8>, StreamBlob) {
        let mut b = Vec::new();
        let d = tree.encode(&mut b).unwrap();
        (b, d)
    }
    fn fix_checksum(b: &mut [u8]) {
        let n = b.len() - 32;
        let h = Sha256::digest(&b[..n]);
        b[n..].copy_from_slice(&h);
    }

    #[test]
    fn cap_and_early_bounds_are_independent() {
        assert!(check_limits(MAX_ENTRIES, MAX_BLOB_BYTES).is_ok());
        assert!(check_limits(MAX_ENTRIES + 1, 0).is_err());
        assert!(check_limits(0, MAX_BLOB_BYTES + 1).is_err());
        assert_eq!(encoded_bounds(0).unwrap(), (52, 52));
        assert_eq!(encoded_bounds(1).unwrap(), (131, 370));
        assert_eq!(encoded_bounds(2).unwrap(), (210, 688));
        assert_eq!(
            encoded_bounds(MAX_ENTRIES).unwrap(),
            (7_900_052, 31_800_052)
        );
        assert!(encoded_bounds(MAX_ENTRIES + 1).is_err());
        let mut h = header(TreeKind::World, MAX_ENTRIES, MAX_BLOB_BYTES).unwrap();
        assert_eq!(
            parse_header(&h).unwrap(),
            (TreeKind::World, MAX_ENTRIES, MAX_BLOB_BYTES)
        );
        h[8..12].copy_from_slice(&((MAX_ENTRIES + 1) as u32).to_be_bytes());
        assert!(parse_header(&h).is_err());
        h[8..12].copy_from_slice(&0u32.to_be_bytes());
        h[12..20].copy_from_slice(&(MAX_BLOB_BYTES + 1).to_be_bytes());
        assert!(parse_header(&h).is_err());
        let (empty, _) = entry("empty", b"");
        assert!(validate_file_reference(&empty).is_ok());
        let mut wrong = empty.clone();
        wrong.file = StreamBlob::from_parts(&"0".repeat(64), 0).unwrap();
        assert!(validate_file_reference(&wrong).is_err());
        let long = "a".repeat(MAX_PATH_BYTES);
        let t = TreeDescriptor::new(TreeKind::Pack, vec![entry(&long, b"").0]).unwrap();
        let (bytes, anchor) = serialize(&t);
        assert_eq!(bytes.len(), 370);
        assert_eq!(
            TreeDescriptor::decode_trusted(&bytes[..], &anchor, TreeKind::Pack).unwrap(),
            t
        );
        let shortest = TreeDescriptor::new(TreeKind::World, vec![entry("x", b"").0]).unwrap();
        let (bytes, anchor) = serialize(&shortest);
        assert_eq!(bytes.len(), 131);
        assert!(TreeDescriptor::decode_trusted(&bytes[..], &anchor, TreeKind::World).is_ok());
        // Malformed trusted lengths must return before reading any entry.
        struct HeaderOnly {
            h: [u8; HEADER_BYTES],
            pos: usize,
        }
        impl Read for HeaderOnly {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                assert!(self.pos < self.h.len(), "invalid bounds touched entry");
                let n = b.len().min(self.h.len() - self.pos);
                b[..n].copy_from_slice(&self.h[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        for size in [130, 371] {
            let expected = StreamBlob::from_parts(&"0".repeat(64), size).unwrap();
            let reader = HeaderOnly {
                h: header(TreeKind::World, 1, 0).unwrap(),
                pos: 0,
            };
            assert_eq!(
                TreeDescriptor::decode_trusted(reader, &expected, TreeKind::World)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn golden_empty_kind_and_limits() {
        let cases = [
            (
                TreeKind::World,
                "2bc40a6412de0b2857e137bd3f71ce362b607eb741ae839e77f5b42b8c22c3fa",
            ),
            (
                TreeKind::Pack,
                "8861bb1d55f3befab872c9110970d73b092fb5f4cdd8b40725536375b8f82de8",
            ),
        ];
        for (kind, sha) in cases {
            let (bytes, desc) = serialize(&TreeDescriptor::new(kind, vec![]).unwrap());
            assert_eq!(bytes.len(), 52);
            assert_eq!(desc.digest(), sha);
            assert!(TreeDescriptor::decode_trusted(&bytes[..], &desc, kind)
                .unwrap()
                .entries()
                .is_empty());
        }
        assert_eq!(MAX_TREE_BYTES, 31_800_052);
        assert!(header(TreeKind::World, MAX_ENTRIES, MAX_BLOB_BYTES).is_ok());
        assert!(header(TreeKind::World, MAX_ENTRIES + 1, 0).is_err());
        assert!(header(TreeKind::World, 0, MAX_BLOB_BYTES + 1).is_err());
        assert!(path_key(&"a".repeat(MAX_PATH_BYTES)).is_ok());
        assert!(path_key(&vec!["a"; MAX_DEPTH].join("/")).is_ok());
        let (e, _) = entry("world.dat", b"abc");
        for n in [83, 85, 84, 120 + 36, MAX_MANIFEST_BYTES + 1] {
            let mut wrong = e.clone();
            wrong.manifest = StreamBlob::from_parts(e.manifest.digest(), n).unwrap();
            assert!(TreeDescriptor::new(TreeKind::World, vec![wrong]).is_err());
        }
        let mut wrong = e.clone();
        wrong.file = StreamBlob::from_parts(&"0".repeat(64), 0).unwrap();
        assert!(TreeDescriptor::new(TreeKind::World, vec![wrong]).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn real_cas_checks_reference_and_all_chunks_without_output() {
        use crate::qlfs::{chunk_engine::put_chunked_public, stream_cas::StreamingCas};
        use std::fs;
        let dir = std::env::temp_dir().join(format!(
            "qlfs-tree-verify-{}",
            crate::platform::uuid().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let store = StreamingCas::open(&dir).unwrap();
        let payload = b"QLTR test public content";
        let obj = put_chunked_public(
            &store,
            &payload[..],
            ChunkPolicy::FixedV1,
            payload.len() as u64,
        )
        .unwrap();
        let m = ChunkManifest::new(obj.summary().clone(), obj.chunks().to_vec()).unwrap();
        let mut bytes = Vec::new();
        let descriptor = m.encode(&mut bytes).unwrap();
        store.put_verified_public(&bytes[..], &descriptor).unwrap();
        let a = TreeEntry {
            path: "world/level.dat".into(),
            file: obj.summary().whole.clone(),
            manifest: descriptor,
        };
        let t = TreeDescriptor::new(TreeKind::World, vec![a.clone()]).unwrap();
        assert!(t.verify_public_cas(&store).is_ok());
        let mut wrong = a.clone();
        wrong.file = StreamBlob::from_parts(&"0".repeat(64), a.file.size()).unwrap();
        assert!(TreeDescriptor::new(TreeKind::World, vec![wrong])
            .unwrap()
            .verify_public_cas(&store)
            .is_err());
        let blob = obj.chunks()[0].blob.digest();
        fs::remove_file(
            dir.join(".qlcas-v1")
                .join(&blob[..2])
                .join(format!("{blob}.blob")),
        )
        .unwrap();
        assert!(t.verify_public_cas(&store).is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "explicit isolated tree-root publication VM fault fixture"]
    fn tree_powercut_fixture() {
        use crate::qlfs::{chunk_engine::put_chunked_public, stream_cas::StreamingCas};
        use std::{io::Write as _, time::Duration};
        let root = std::path::PathBuf::from(std::env::var("QLFS_TREE_ROOT").unwrap());
        assert!(root
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("qlfs-tree-powercut-"));
        let phase = std::env::var("QLFS_TREE_PHASE").unwrap();
        assert!(["Prepared", "Published"].contains(&phase.as_str()));
        let mode = std::env::var("QLFS_TREE_MODE").unwrap();
        let data = [
            ("level.dat", &b"QLTR fixture level"[..]),
            ("region/r.0.0.mca", &b"QLTR fixture region"[..]),
        ];
        let mut entries = Vec::new();
        let store = StreamingCas::open(&root).unwrap();
        for (path, bytes) in data {
            let (e, manifest) = entry(path, bytes);
            if mode == "write" {
                let obj =
                    put_chunked_public(&store, bytes, ChunkPolicy::FixedV1, bytes.len() as u64)
                        .unwrap();
                assert_eq!(obj.summary().whole, e.file);
                store
                    .put_verified_public(&manifest[..], &e.manifest)
                    .unwrap();
            }
            entries.push(e);
        }
        let tree = TreeDescriptor::new(TreeKind::World, entries).unwrap();
        let (bytes, anchor) = serialize(&tree);
        match mode.as_str() {
            "write" => {
                tree.verify_public_cas(&store).unwrap();
                if phase == "Published" {
                    store.put_verified_public(&bytes[..], &anchor).unwrap();
                }
                println!(
                    "QLFS_TREE_READY {phase} {} {}",
                    anchor.digest(),
                    anchor.size()
                );
                io::stdout().flush().unwrap();
                std::thread::sleep(Duration::from_secs(180));
                panic!("fixture must be interrupted");
            }
            "verify" => {
                assert_eq!(std::env::var("QLFS_TREE_SHA").unwrap(), anchor.digest());
                assert_eq!(
                    std::env::var("QLFS_TREE_LEN").unwrap(),
                    anchor.size().to_string()
                );
                tree.verify_public_cas(&store).unwrap();
                if phase == "Prepared" {
                    assert!(store.verify(&anchor).is_err());
                    store.put_verified_public(&bytes[..], &anchor).unwrap();
                } else {
                    store.verify(&anchor).unwrap();
                }
                let mut restored = Vec::new();
                store.copy_verified(&anchor, &mut restored).unwrap();
                assert_eq!(restored, bytes);
                TreeDescriptor::decode_trusted(&restored[..], &anchor, TreeKind::World)
                    .unwrap()
                    .verify_public_cas(&store)
                    .unwrap();
                println!("QLFS_TREE_VERIFIED {phase}");
            }
            _ => panic!("invalid fixture mode"),
        }
    }

    #[test]
    fn canonical_roundtrip_and_distinct_kind() {
        let (a, _) = entry("region/r.0.0.mca", b"A");
        let (b, _) = entry("LEVEL.dat", b"xyz");
        for kind in [TreeKind::World, TreeKind::Pack] {
            let tree = TreeDescriptor::new(kind, vec![a.clone(), b.clone()]).unwrap();
            assert_eq!(tree.entries()[0].path, "LEVEL.dat");
            assert_eq!(tree.kind(), kind);
            assert_eq!(tree.total_bytes(), 4);
            let (bytes, anchor) = serialize(&tree);
            assert_eq!(&bytes[..4], b"QLTR");
            assert_eq!(bytes[4], 1);
            assert_eq!(bytes[5], if kind == TreeKind::World { 1 } else { 2 });
            assert_eq!(anchor.size(), bytes.len() as u64);
            assert_eq!(anchor.digest(), format!("{:x}", Sha256::digest(&bytes)));
            assert_eq!(TreeDescriptor::decode_checked(&bytes[..]).unwrap(), tree);
            assert_eq!(
                TreeDescriptor::decode_trusted(&bytes[..], &anchor, kind).unwrap(),
                tree
            );
            assert!(TreeDescriptor::decode_trusted(
                &bytes[..],
                &anchor,
                if kind == TreeKind::World {
                    TreeKind::Pack
                } else {
                    TreeKind::World
                }
            )
            .is_err());
            assert_eq!(
                serialize(&TreeDescriptor::new(kind, vec![b.clone(), a.clone()]).unwrap()).0,
                bytes
            );
        }
    }
    #[test]
    fn hostile_paths_aliases_and_parent_conflicts_refused() {
        for path in [
            "", "/foo", "a/", "a//b", "a/../b", "a/./b", "a\\b", "C:foo", "a:foo", "NUL.txt",
            "a/COM1", "a.", "a ", "a b", "é", "a/CONIN$",
        ] {
            assert!(
                TreeDescriptor::new(TreeKind::World, vec![entry(path, b"x").0]).is_err(),
                "accepted {path}"
            );
        }
        let long = "a".repeat(241);
        assert!(TreeDescriptor::new(TreeKind::World, vec![entry(&long, b"x").0]).is_err());
        let deep = vec!["a"; 33].join("/");
        assert!(TreeDescriptor::new(TreeKind::World, vec![entry(&deep, b"x").0]).is_err());
        for paths in [
            vec!["A.dat", "a.dat"],
            vec!["a", "a-b", "a/b"],
            vec!["z/A", "z/a-b", "Z/a/x"],
            vec!["D/a", "d/b"],
            vec!["a/F/x", "a/f/y"],
        ] {
            assert!(TreeDescriptor::new(
                TreeKind::World,
                paths.into_iter().map(|p| entry(p, b"x").0).collect()
            )
            .is_err());
        }
    }
    #[test]
    fn strict_parser_rejects_truncation_trailing_wrong_order_and_untrusted_changes() {
        let tree = TreeDescriptor::new(
            TreeKind::World,
            vec![entry("aaa", b"x").0, entry("bbb", b"y").0],
        )
        .unwrap();
        let (bytes, anchor) = serialize(&tree);
        for i in 0..bytes.len() {
            assert!(
                TreeDescriptor::decode_checked(&bytes[..i]).is_err(),
                "truncation {i}"
            );
        }
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(TreeDescriptor::decode_checked(&extended[..]).is_err());
        for i in [0, 4, 5, 6, 7] {
            let mut x = bytes.clone();
            x[i] = 0xff;
            fix_checksum(&mut x);
            assert!(TreeDescriptor::decode_checked(&x[..]).is_err());
        }
        let mut wrong = bytes.clone();
        let span = RECORD_BYTES + 3;
        let (head, remain) = wrong.split_at_mut(HEADER_BYTES);
        let _ = head;
        let (first, rest) = remain.split_at_mut(span);
        first.swap_with_slice(&mut rest[..span]);
        fix_checksum(&mut wrong);
        assert!(TreeDescriptor::decode_checked(&wrong[..]).is_err());
        let mut changed = bytes.clone();
        changed[22] = b'z';
        fix_checksum(&mut changed);
        assert!(TreeDescriptor::decode_trusted(&changed[..], &anchor, TreeKind::World).is_err());
        let mut invalid = bytes.clone();
        invalid[8..12].copy_from_slice(&((MAX_ENTRIES + 1) as u32).to_be_bytes());
        fix_checksum(&mut invalid);
        assert!(TreeDescriptor::decode_checked(&invalid[..]).is_err());
        let mut oversized = bytes.clone();
        oversized[12..20].copy_from_slice(&(MAX_BLOB_BYTES + 1).to_be_bytes());
        fix_checksum(&mut oversized);
        assert!(TreeDescriptor::decode_checked(&oversized[..]).is_err());
        let mut out = bytes.clone();
        out[20..22].copy_from_slice(&241u16.to_be_bytes());
        fix_checksum(&mut out);
        assert!(TreeDescriptor::decode_checked(&out[..]).is_err());
    }
    #[test]
    fn verifies_referenced_manifest_bytes_and_file_metadata() {
        let (a, bytes) = entry("file.dat", b"abc");
        let tree = TreeDescriptor::new(TreeKind::World, vec![a.clone()]).unwrap();
        assert!(tree
            .verify_references(|d| {
                assert_eq!(d, &a.manifest);
                Ok(&bytes[..])
            })
            .is_ok());
        let (_, other) = entry("file.dat", b"xyz");
        assert!(tree.verify_references(|_| Ok(&other[..])).is_err());
        let mut wrong = a.clone();
        wrong.file = StreamBlob::from_parts(&"0".repeat(64), 3).unwrap();
        let tree = TreeDescriptor::new(TreeKind::World, vec![wrong]).unwrap();
        assert!(tree.verify_references(|_| Ok(&bytes[..])).is_err());
    }
}

#[cfg(windows)]
#[path = "tree_restore.rs"]
pub(super) mod restore;
#[cfg(windows)]
pub use restore::{
    recover_tree, restore_to_new_tree, RecoveryOutcome, RestoreError, RestoreOutcome,
};

#[cfg(test)]
#[test]
fn v2_directory_marker_decodes_and_reencodes_exactly() {
    let mut bytes = header(TreeKind::World, 1, 0).unwrap().to_vec();
    bytes[4] = 2;
    bytes.extend_from_slice(&5u16.to_be_bytes());
    bytes.extend_from_slice(b"empty");
    bytes.extend_from_slice(&[0; RECORD_BYTES - 2]);
    bytes.extend_from_slice(&Sha256::digest(&bytes));
    let tree = TreeDescriptor::decode_checked(&bytes[..]).unwrap();
    assert!(tree.entries().is_empty());
    let mut encoded = Vec::new();
    tree.encode(&mut encoded).unwrap();
    assert_eq!(encoded, bytes);
}

#[cfg(test)]
#[test]
fn v2_rejects_ambiguous_nodes_and_noncanonical_markers() {
    let dir = |path: &str| path.to_owned();
    let zero_tree = |version, paths: &[&str], mutate: Option<usize>| {
        let mut bytes = header(TreeKind::World, paths.len(), 0).unwrap().to_vec();
        bytes[4] = version;
        for path in paths {
            bytes.extend_from_slice(&(path.len() as u16).to_be_bytes());
            bytes.extend_from_slice(path.as_bytes());
            bytes.extend_from_slice(&[0; RECORD_BYTES - 2]);
        }
        if let Some(i) = mutate {
            bytes[i] = 1;
        }
        bytes.extend_from_slice(&Sha256::digest(&bytes));
        bytes
    };
    for paths in [
        &["a", "A"][..],
        &["a", "a/b"],
        &["a/x", "A/y"],
        &["z", "a"],
        &["bad name"],
    ] {
        assert!(
            TreeDescriptor::decode_checked(&zero_tree(2, paths, None)[..]).is_err(),
            "{paths:?}"
        );
    }
    assert!(TreeDescriptor::decode_checked(&zero_tree(1, &["a"], None)[..]).is_err());
    assert!(TreeDescriptor::decode_checked(&zero_tree(2, &[], None)[..]).is_err());
    assert!(TreeDescriptor::decode_checked(&zero_tree(2, &["a"], Some(23))[..]).is_err());
    let tree =
        TreeDescriptor::new_with_empty_dirs(TreeKind::World, vec![], vec![dir("z"), dir("a")])
            .unwrap();
    assert_eq!(tree.empty_directories(), &[dir("a"), dir("z")]);
    let mut encoded = Vec::new();
    tree.encode(&mut encoded).unwrap();
    assert_eq!(encoded, zero_tree(2, &["a", "z"], None));
    let file = tests::entry("a", b"data").0;
    for path in ["A", "a/sub"] {
        assert!(TreeDescriptor::new_with_empty_dirs(
            TreeKind::World,
            vec![file.clone()],
            vec![dir(path)],
        )
        .is_err());
    }
    let nested = tests::entry("a/b", b"data").0;
    assert!(
        TreeDescriptor::new_with_empty_dirs(TreeKind::World, vec![nested], vec![dir("a")]).is_err()
    );
    let legacy = TreeDescriptor::new(TreeKind::World, vec![file]).unwrap();
    let mut encoded = Vec::new();
    legacy.encode(&mut encoded).unwrap();
    assert_eq!(encoded[4], 1);
    let checksum = encoded.len() - TRAILER_BYTES;
    encoded[4] = 2;
    let digest = Sha256::digest(&encoded[..checksum]);
    encoded[checksum..].copy_from_slice(&digest);
    assert!(TreeDescriptor::decode_checked(&encoded[..]).is_err());
}
